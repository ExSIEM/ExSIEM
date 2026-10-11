/**
 * `top N <field>` / `rare N <field>` grouped in memory, over a field that no
 * source column provides.
 *
 * WHY THIS IS ITS OWN MODULE AND NOT A BLOCK IN applyPostProcessing(). It used
 * to be one, and it was the FIRST thing that function did — which put it ahead
 * of every pipe that CREATES a field: `| eval`, `| rex`, `| bin`, `| extract`,
 * `| risk`. So `top N <computed field>` read a field that did not exist yet on
 * any row, bucketed all of them under one undefined key, and answered with a
 * single null-keyed row. Measured on 120 rows, 80 info and 40 warn:
 *
 *     | eval lvl = level | count by lvl   lvl=info count=80   lvl=warn count=40
 *     | eval lvl = level | top 1 lvl      lvl=null  count=120
 *
 * `top 10 <something>` is the first query an analyst writes, and over a computed
 * key it returned one unlabelled bar holding everything. The caller now invokes
 * this after the computed-field pre-apply pass and the in-memory `stats`
 * grouping, on the same rows that grouping sees.
 *
 * Pinned by tests/exql-count-by-is-not-one-per-group.test.ts.
 */

/** The `top`/`rare` pipe, structurally — kept loose so this module stays leaf. */
export interface TopRarePipeLike {
  type: string;
  args: {
    /** The normalized column the parser resolved the typed name to. */
    field?: string;
    /** The name as TYPED, which is what an `eval`/`rex`-computed field is called. */
    rawField?: string;
    n?: number;
  };
}

export interface TopRareOptions {
  /** The engine's field-name normalizer, so an unresolved raw name can fall back. */
  normalizeField: (field: string) => string;
  /**
   * The label an upstream in-memory aggregation wrote its COUNT under, when it
   * wrote one. Rows that are already counts are SUMMED, not re-counted: counting
   * them gives every bucket the number of aggregate rows in it, which is 1. Only
   * a count-valued label qualifies — summing an `avg` or a `p95` is meaningless —
   * so the caller passes null for every other aggregate.
   */
  upstreamCountLabel?: string | null;
}

/** Default N when the pipe carries none, matching the parser's own default. */
const DEFAULT_N = 10;

export function groupTopRare(rows: any[], pipe: TopRarePipeLike, opts: TopRareOptions): any[] {
  // Group under the ANALYST'S name for the field when the pipeline computed one:
  // `eval lvl = level` writes `lvl`, while args.field carries the normalized DB
  // column the parser resolved it to. Same precedence as the stats grouping's
  // effectiveByFields.
  const rawName = pipe.args.rawField;
  const field = (rawName && rows.length > 0 && rawName in rows[0]) ? rawName : (pipe.args.field as string);
  const countLabel = opts.upstreamCountLabel || null;
  const weightOf = (r: any): number => {
    if (!countLabel) return 1;
    const v = Number(r[countLabel]);
    return Number.isFinite(v) ? v : 1;
  };
  const counts = new Map<string, { key: any; count: number }>();
  for (const r of rows) {
    const raw = r[field] ?? r[opts.normalizeField(field)];
    const k = String(raw ?? "");
    const cur = counts.get(k) ?? { key: raw, count: 0 };
    cur.count += weightOf(r);
    counts.set(k, cur);
  }
  const ordered = [...counts.values()].sort((a, b) =>
    pipe.type === "top" ? b.count - a.count : a.count - b.count);
  const n = Math.max(1, pipe.args.n ?? DEFAULT_N);
  return ordered.slice(0, n).map(({ key, count }) => ({ [field]: key, count }));
}

/**
 * The count of a group of rows that may ALREADY be counts.
 *
 * A second aggregation pass over one-row-per-group aggregates used `g.length`,
 * which is 1 for every group — so `| eval lvl = level | count by lvl` answered
 * `1` per bucket against 120 rows while `stats count by lvl` answered 80 and 40.
 * Summing an existing count is correct for both inputs and needs no flag plumbed
 * through the fetch path: raw rows carry no count label and fall back to counting
 * themselves, and partial counts from a `bin` pass compose the same way.
 */
export function countOrSum(group: any[], countLabel: string): number {
  const pre = group.map((r) => r[countLabel]);
  return pre.every((v) => typeof v === "number" && Number.isFinite(v))
    ? pre.reduce((a: number, b: number) => a + b, 0)
    : group.length;
}
