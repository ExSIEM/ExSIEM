/**
 * What a plain-English question fixes, whoever translates it — and whether a
 * translation kept it.
 *
 * The model path (server/exqlGenerator.ts) used to check one thing about a
 * model's query beyond its syntax: that every IP, hash and CVE in the question
 * appeared in it. A query that dropped the user or host the analyst named,
 * searched FOR the address they excluded, required every item of an "a or b"
 * list, or ran over a different window than the one they asked for was valid
 * ExQL, and it ran in place of the built-in translation — which, by then, read
 * every one of those correctly (tests/nl-plain-english-benchmark.test.ts).
 *
 * The facts are taken from the built-in translation, and only where it
 * repeats the analyst's own words: a value of one of its filters that the
 * question contains as a word ("jdoe", "10.0.0.5", "web01", "3389", "T1110",
 * a quoted phrase), with the polarity the translation gave it. Interpretations
 * — a log family, an event id the rules chose, a level, the word "fail" — are
 * not facts: a model may express those differently and be right.
 */
import { parseExQLQuery, parseTimeRange } from "./exqlEngine";
import { translateNaturalLanguageToExQL, extractTimeToken, type NlTranslateFilters } from "./nlHeuristicTranslator";

interface F { field: string; operator: string; value: unknown }
interface Parsed {
  source?: string;
  filters?: F[];
  pipes?: Array<{ type: string; args: Record<string, unknown> }>;
  timeRange?: { start?: Date | null; end?: Date | null };
  parseErrors?: string[];
}

export interface QuestionFact { value: string; negated: boolean }
export interface QuestionFacts {
  /** The built-in translation: the draft a model is shown. */
  draft: string;
  /** Values the analyst typed, and whether the question excludes them. */
  literals: QuestionFact[];
  /** Groups of typed values the question gives as alternatives ("a or b"). */
  alternatives: string[][];
  /**
   * The built-in's own OR groups (an activity's event ids and phrases): one of
   * each group must be kept. A leg that happens to be a word of the question
   * ("new user", "cleared") is not a value the analyst typed — a model that
   * keeps 4720 and drops it is right (found by the replayed answers, 2026-12-13).
   */
  anyOf: string[][];
  /** The window the question names, read by the built-in translator; null when it names none. */
  window: { token: string; start: number | null; end: number | null } | null;
  /** The log families or source the question is about (ssh, rdp, alerts); empty when it names none. */
  scope: string[];
  /** The aggregation the question asks for (`count by user`, `top 10 host.name`); null when it asks for events. */
  aggregate: string | null;
  /** The levels the question names (error, warn); empty when it names none. */
  levels: string[];
  /** Shapes the question asks for: a row count (`head 50`), an order (`sort`), a size threshold (`where bytes > N`). */
  shapes: Array<{ type: "head" | "tail" | "sort" | "compare"; field?: string; text: string }>;
}
const COMPARE = new Set([">", "<", ">=", "<="]);

/** Pipes that answer "how many / which most / over time" rather than listing events. */
const AGGREGATES = new Set(["count", "stats", "multistats", "top", "rare", "timechart", "dedup", "eventstats", "streamstats", "chart", "timeline", "transaction"]);
const familiesOf = (p: Parsed): string[] => (p.filters ?? []).filter((f) => f.field.startsWith("_virtual_")).map((f) => f.field.slice("_virtual_".length));

const NEGATIVE = (op: string): boolean => op === "!=" || op.startsWith("not");
const splitValues = (v: unknown): string[] =>
  String(v ?? "").split(/[|,]/).map((x) => x.trim().replace(/^["']+|["']+$/g, "")).filter(Boolean);
const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** The value as a word of the text, not a piece of a longer word: "fail" is not in "failed". */
const isWordOf = (value: string, text: string): boolean =>
  new RegExp(String.raw`(?:^|[^\w.@$\\-])${escapeRe(value)}(?=$|[^\w@$\\-]|\.(?:\s|$))`, "i").test(text);

function parse(exql: string): Parsed {
  try { return parseExQLQuery(exql) as Parsed; } catch { return { parseErrors: ["unparseable"] }; }
}

/** Every leaf filter of a parsed query: the base, `where`, and each OR group of `where_or`. */
function leaves(p: Parsed): Array<F & { inOr: boolean }> {
  const out: Array<F & { inOr: boolean }> = (p.filters ?? []).map((f) => ({ ...f, inOr: f.operator === "in" || f.operator === "or_contains" }));
  for (const x of p.pipes ?? []) {
    if (x.type === "where") out.push({ ...(x.args as unknown as F), inOr: false });
    else if (x.type === "where_or") for (const g of (x.args.orGroups as F[][]) ?? []) for (const f of g) out.push({ ...f, inOr: true });
  }
  return out;
}

export function questionFacts(question: string, filters: NlTranslateFilters = {}): QuestionFacts {
  const draft = translateNaturalLanguageToExQL(question, filters);
  const p = parse(draft);
  const literals = new Map<string, QuestionFact>();
  const alternatives: string[][] = [];
  const anyOf: string[][] = [];
  const typed = (v: string) => v.length > 1 && isWordOf(v, question);
  const uniq = (vs: string[]) => Array.from(new Map(vs.map((v) => [v.toLowerCase(), v])).values());
  const orGroups: string[][] = [
    ...(p.filters ?? []).filter((f) => f.operator === "in" || f.operator === "or_contains").map((f) => splitValues(f.value)),
    ...(p.pipes ?? []).filter((x) => x.type === "where_or").map((x) => ((x.args.orGroups as F[][]) ?? []).flatMap((g) => g.flatMap((f) => splitValues(f.value)))),
  ];
  const ruleLegs = new Set<string>();
  for (const g of orGroups) {
    if (g.every((v) => v.length <= 1 || isWordOf(v, question))) continue;
    anyOf.push(uniq(g));
    for (const v of g) ruleLegs.add(v.toLowerCase());
  }
  for (const f of leaves(p)) {
    if (f.field.startsWith("_virtual_") || f.field === "level") continue;
    const vals = uniq(splitValues(f.value).filter((v) => typed(v) && !ruleLegs.has(v.toLowerCase())));
    for (const v of vals) {
      const key = v.toLowerCase();
      if (!literals.has(key)) literals.set(key, { value: v, negated: NEGATIVE(f.operator) });
    }
    if (vals.length > 1 && !NEGATIVE(f.operator)) alternatives.push(vals);
  }
  // Alternatives written as a where_or: one value per group.
  for (const x of p.pipes ?? []) {
    if (x.type !== "where_or") continue;
    // ip:X is a source-or-destination OR of one address: not a list.
    const vals = uniq(((x.args.orGroups as F[][]) ?? []).flatMap((g) => g.flatMap((f) => splitValues(f.value))).filter((v) => typed(v) && !ruleLegs.has(v.toLowerCase())));
    if (vals.length > 1) alternatives.push(vals);
  }
  const token = extractTimeToken(question).token;
  const window = token
    ? { token, start: p.timeRange?.start ? new Date(p.timeRange.start).getTime() : null, end: p.timeRange?.end ? new Date(p.timeRange.end).getTime() : null }
    : null;
  const scope = familiesOf(p);
  if (!scope.length && p.source && p.source !== "logs") scope.push(p.source);
  const agg = (p.pipes ?? []).find((x) => AGGREGATES.has(x.type));
  const aggregate = agg ? (draft.split("|").slice(1).map((x) => x.trim()).find((x) => x.toLowerCase().startsWith(agg.type)) ?? agg.type) : null;
  const levels = Array.from(new Set(leaves(p).filter((f) => f.field === "level" && !NEGATIVE(f.operator)).flatMap((f) => splitValues(f.value))))
    .filter((l) => new RegExp(String.raw`\b(?:${l === "warn" ? "warn(?:ing)?s?" : `${escapeRe(l)}s?`}|critical|severity)\b`, "i").test(question));
  const shapes: QuestionFacts["shapes"] = [];
  const pipeText = draft.split("|").slice(1).map((x) => x.trim());
  for (const x of p.pipes ?? []) {
    if (x.type === "head" || x.type === "tail" || x.type === "sort") {
      // A head or sort that only shapes a ranking ("top 10 users") is the ranking's, already checked.
      if (aggregate) continue;
      shapes.push({ type: x.type, text: pipeText.find((t) => t.toLowerCase().startsWith(x.type)) ?? x.type });
    } else if (x.type === "where" && COMPARE.has(String((x.args as unknown as F).operator))) {
      const f = x.args as unknown as F;
      shapes.push({ type: "compare", field: f.field, text: `where ${f.field} ${f.operator} ${String(f.value)}` });
    }
  }
  return { draft, literals: Array.from(literals.values()), alternatives, anyOf, window, scope, aggregate, levels, shapes };
}

/**
 * What a translation got wrong about the question, one sentence each, worded
 * for the model that wrote it. Empty when it kept every fact.
 */
export function factProblems(exql: string, facts: QuestionFacts, opts: { checkWindow?: boolean } = {}): string[] {
  const p = parse(exql);
  if (p.parseErrors?.length) return [];   // syntax is validateExQL's to report
  const ls = leaves(p);
  const text = exql.toLowerCase();
  const holding = (v: string) => ls.filter((f) => splitValues(f.value).some((x) => x.toLowerCase() === v.toLowerCase() || x.toLowerCase().includes(v.toLowerCase())));
  const problems: string[] = [];
  for (const { value, negated } of facts.literals) {
    const fs = holding(value);
    const pos = fs.filter((f) => !NEGATIVE(f.operator)), neg = fs.filter((f) => NEGATIVE(f.operator));
    if (negated) {
      if (!neg.length) problems.push(pos.length
        ? `It searches FOR "${value}", but the question EXCLUDES it — write it as an exclusion (NOT …, != or not_contains).`
        : `It drops the exclusion of "${value}" that the question asks for.`);
    } else if (neg.length && !pos.length) {
      problems.push(`It EXCLUDES "${value}", but the question asks FOR it.`);
    } else if (!fs.length && !text.includes(value.toLowerCase())) {
      problems.push(`It drops "${value}", which the question names.`);
    }
  }
  for (const group of facts.alternatives) {
    // Every alternative held only by its own ANDed condition: the query requires all of them.
    const anded = group.every((v) => { const fs = holding(v).filter((f) => !NEGATIVE(f.operator)); return fs.length > 0 && fs.every((f) => !f.inOr); });
    if (anded && !/\bOR\b/.test(exql)) problems.push(`It requires ALL of ${group.map((v) => `"${v}"`).join(", ")}, but the question asks for ANY of them — group them with OR in parentheses.`);
  }
  for (const group of facts.anyOf) {
    if (!group.some((v) => holding(v).length || text.includes(v.toLowerCase()))) problems.push(`It drops all of ${group.map((v) => `"${v}"`).join(", ")}; keep at least one.`);
  }
  // What the question is about, in whatever form the model chooses — only its
  // ABSENCE is a problem. A model that answered "ssh or rdp logins" with
  // `logs last 24h` passed every check above: the question names no value.
  const narrowed = (p.source && p.source !== "logs") || ls.some((f) => !["level", "timestamp"].includes(f.field));
  if (facts.scope.length && !narrowed) problems.push(`It searches every event, but the question is about ${facts.scope.join(" or ")}.`);
  if (facts.aggregate && !(p.pipes ?? []).some((x) => AGGREGATES.has(x.type))) {
    problems.push(`The question asks for a count, ranking or chart (for example \`| ${facts.aggregate}\`), but the query only lists events.`);
  }
  if (facts.levels.length && !ls.some((f) => /^(?:level|severity|log\.level)$/i.test(f.field)) && !/\b(?:error|warn|critical|severity)/i.test(text)) {
    problems.push(`It drops the level the question asks for (${facts.levels.join(" or ")}).`);
  }
  for (const sh of facts.shapes) {
    const kept = sh.type === "compare"
      ? ls.some((f) => f.field === sh.field && COMPARE.has(f.operator))
      : (p.pipes ?? []).some((x) => x.type === sh.type || (sh.type === "sort" && x.type === "multisort"));
    if (!kept) problems.push(`The question asks for \`| ${sh.text}\` (or its equivalent), which the query lacks.`);
  }
  if (opts.checkWindow !== false && facts.window?.start != null) {
    const s = p.timeRange?.start ? new Date(p.timeRange.start).getTime() : null;
    const ref = parseTimeRange(facts.window.token).start?.getTime() ?? facts.window.start;
    if (s == null || Math.abs(s - facts.window.start) > 60_000 && Math.abs(s - ref) > 60_000) {
      problems.push(`Its time window is not the one the question asks for ("${facts.window.token}").`);
    }
  }
  return problems;
}
