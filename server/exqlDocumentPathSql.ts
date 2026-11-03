/**
 * A document path (`np.user.name`, `rp.dns.answers.0.data`) read in SQL exactly
 * the way readPayloadPath (server/exqlPayloadFields.ts) reads it in memory
 * (Assessment 110, Q12).
 *
 * PostgreSQL's `#>` walks objects by key and arrays by numeric index, and stops
 * (NULL) at an array asked for a key. readPayloadPath — used by the historical
 * tiers' predicates (documentFilterMatches), by `table`/`fields` and by every
 * pipe — reads an array asked for a key MEMBER-WISE: `user.name` over
 * `user: [{name:"a"},{name:"b"}]` is `["a","b"]`. So `where np.user.name = b`
 * matched that event on ClickHouse and the cold archive and missed it on
 * PostgreSQL, where the same event reads back as its own field table shows it.
 *
 * The rule, segment by segment (readPayloadPath is the definition):
 *   object, any segment        → the member of that name (own keys only)
 *   array,  numeric segment    → the element at that index
 *   array,  other segment      → each OBJECT element's member of that name, in
 *                                order, elements without it skipped; none → NULL,
 *                                one → that value itself, more → an array of them
 *   anything else              → NULL
 *
 * `#>` and that rule agree until the first member-wise step, so the plain `#>`
 * is kept whenever no prefix of the path that `#>` resolves is an array
 * followed by a key segment — the common case pays one extra jsonb_typeof per
 * such prefix and nothing else. Only when one is, the stepwise reader runs.
 */

import { sql, type SQL } from "drizzle-orm";

/** Path segments PostgreSQL may see inside sql.raw — the caller validated [A-Za-z0-9_]. */
const SAFE_SEGMENT = /^[A-Za-z0-9_]+$/;
const NUMERIC = /^\d+$/;
/** The largest index `jsonb -> int` accepts; a longer digit run is an index no array has. */
const MAX_INDEX = 2_147_483_647;

/** One step of readPayloadPath over the jsonb expression `cur` (SQL text). */
function step(cur: string, seg: string): string {
  const key = `'${seg}'`;
  if (NUMERIC.test(seg)) {
    const n = Number(seg);
    const byIndex = n <= MAX_INDEX ? `_c.v -> ${n}` : "NULL::jsonb";
    return `(SELECT CASE jsonb_typeof(_c.v) WHEN 'array' THEN ${byIndex} WHEN 'object' THEN _c.v -> ${key} END FROM (SELECT ${cur} AS v) _c)`;
  }
  return `(SELECT CASE jsonb_typeof(_c.v)
    WHEN 'object' THEN _c.v -> ${key}
    WHEN 'array' THEN (SELECT CASE count(*) WHEN 0 THEN NULL WHEN 1 THEN (array_agg(_e.x -> ${key}))[1] ELSE jsonb_agg(_e.x -> ${key} ORDER BY _e.n) END
      FROM jsonb_array_elements(_c.v) WITH ORDINALITY AS _e(x, n)
      WHERE jsonb_typeof(_e.x) = 'object' AND _e.x ? ${key})
    END FROM (SELECT ${cur} AS v) _c)`;
}

/**
 * The jsonb node at `segments` inside `docCol`, read as readPayloadPath reads
 * it. Returns SQL text for sql.raw; throws on a segment outside [A-Za-z0-9_]
 * (the caller has already refused those — this is the second lock).
 */
export function documentPathNodeSql(docCol: "normalized_payload" | "raw_payload", segments: string[]): string {
  if (segments.length === 0 || !segments.every((s) => SAFE_SEGMENT.test(s))) throw new Error("unsafe document path");
  const plain = `${docCol} #> '{${segments.join(",")}}'`;
  // Prefixes where `#>` would stop at an array asked for a key (k = 0 is the document itself).
  const forks: string[] = [];
  for (let k = 0; k < segments.length; k++) {
    if (NUMERIC.test(segments[k])) continue;
    forks.push(k === 0 ? `jsonb_typeof(${docCol}) = 'array'` : `jsonb_typeof(${docCol} #> '{${segments.slice(0, k).join(",")}}') = 'array'`);
  }
  if (forks.length === 0) return plain;
  let walk = docCol as string;
  for (const s of segments) walk = step(walk, s);
  return `(CASE WHEN ${forks.join(" OR ")} THEN ${walk} ELSE ${plain} END)`;
}

// Numeric comparison against a text/JSONB expression whose value may be
// non-numeric. A bare `expr::numeric` throws a Postgres cast error the instant
// any matched row holds non-numeric text (common in heterogeneous JSONB
// payloads), aborting the whole query → the hunt silently returns nothing. This
// guards the cast: rows whose value isn't a plain number yield NULL (unmatched),
// and a non-numeric literal makes the comparison impossible → match nothing.
export function numericCompare(expr: any, op: ">" | "<" | ">=" | "<=", value: any): SQL {
  const num = Number(value);
  if (value === "" || value === null || value === undefined || !Number.isFinite(num)) return sql`1=0`;
  const guarded = sql`(CASE WHEN (${expr}) ~ '^-?[0-9]+(\\.[0-9]+)?$' THEN (${expr})::numeric END)`;
  switch (op) {
    case ">":  return sql`${guarded} > ${num}`;
    case "<":  return sql`${guarded} < ${num}`;
    case ">=": return sql`${guarded} >= ${num}`;
    case "<=": return sql`${guarded} <= ${num}`;
  }
  return sql`1=0`;
}

/**
 * The pieces buildCondition's `np.`/`rp.` branch compiles a predicate from.
 *
 * `jsonNode` — the node (documentPathNodeSql); `jsonExpr` — its text, as `#>>`
 * renders it (a scalar unquoted, an array/object as JSON text, JSON null as
 * NULL). The member-wise forms match documentFilterMatches, which compares
 * each member of an array node: `np.user.age > 30` holds when ANY user is over
 * 30 (the whole-text comparison never could), `between` likewise, and `= null`
 * holds for an array with a JSON-null member.
 */
export function documentPathPredicates(docCol: "normalized_payload" | "raw_payload", segments: string[]) {
  const node = documentPathNodeSql(docCol, segments);
  const jsonNode = sql.raw(node);
  const jsonExpr = sql.raw(`(${node}) #>> '{}'`);
  const member = sql.raw("_m.v");
  const numericMember = (op: ">" | "<" | ">=" | "<=", value: any) => sql`(CASE WHEN jsonb_typeof(${jsonNode}) = 'array'
    THEN EXISTS (SELECT 1 FROM jsonb_array_elements_text(${jsonNode}) AS _m(v) WHERE ${numericCompare(member, op, value)})
    ELSE ${numericCompare(jsonExpr, op, value)} END)`;
  const betweenMember = (lo: any, hi: any) => sql`(CASE WHEN jsonb_typeof(${jsonNode}) = 'array'
    THEN EXISTS (SELECT 1 FROM jsonb_array_elements_text(${jsonNode}) AS _m(v) WHERE ${numericCompare(member, ">=", lo)} AND ${numericCompare(member, "<=", hi)})
    ELSE (${numericCompare(jsonExpr, ">=", lo)} AND ${numericCompare(jsonExpr, "<=", hi)}) END)`;
  const nullMember = sql`(CASE WHEN jsonb_typeof(${jsonNode}) = 'array'
    THEN EXISTS (SELECT 1 FROM jsonb_array_elements(${jsonNode}) AS _m(x) WHERE jsonb_typeof(_m.x) = 'null')
    ELSE ${jsonExpr} IS NULL END)`;
  return { jsonNode, jsonExpr, numericMember, betweenMember, nullMember };
}
