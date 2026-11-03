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
