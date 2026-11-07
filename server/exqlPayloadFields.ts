/**
 * A dotted ECS/ExNorm field works in EVERY pipe, not only the ones that
 * aggregate in SQL.
 *
 * `host.name`, `process.name`, `dns.question.name`, `http.response.status_code`
 * — the engine resolves each to a path inside the `normalized_payload` JSONB
 * column (`np.<path>`), and the SQL aggregation paths build a JSONB expression
 * for it, which is why `count by host.name` and `where host.name = dc-01` have
 * always worked. The IN-MEMORY pipes read `row[field]`, and a fetched row has
 * no `np.host.name` property — it has a `normalizedPayload` object. So they all
 * read undefined. Measured against 40 rows whose payload carries
 * `host.name`, `process.command_line`, `http.response.status_code` and
 * `url.original`:
 *
 *     | table timestamp,host.name,message      the host.name column came back absent
 *     | fields host.name                       {} per row
 *     | dedup host.name                        40 rows → 1, totalCount 1
 *     | sort host.name desc | table host.name   {}
 *     | eval h = host.name | count by h        h = the STRING "hostname"
 *     | len process.command_line as n          n = 0
 *     | urldecode url.original as u            u = ""
 *     | coalesce host.name user as who         the host was ignored
 *     | bin http.response.status_code span=100  every row in one bucket
 *     | delta http.response.status_code        {}
 *
 * Every one of those is a successful-looking answer. This is the half that the
 * engine's own "group by host.name instead" advice depends on being true, and
 * the grouping pipes recommending a field the row pipes cannot read is not a
 * coherent product.
 *
 * THE FIX, once rather than at twenty read sites: the paths a pipeline
 * REFERENCES are copied onto each row before the pipes run, under the key the
 * pipes look for. A key whose path is absent from the payload is left unset, so
 * `fillnull`, `table` and the group-key warnings behave exactly as before for
 * rows that genuinely do not carry the field.
 *
 * Pinned by tests/exql-dotted-field-in-every-pipe.test.ts.
 */

/** The pipe arguments that hold a FIELD NAME, as opposed to a pattern or an alias. */
const FIELD_ARGS = ["field", "rawField", "fnField", "byField"] as const;
const FIELD_LIST_ARGS = ["fields", "byFields", "rawByFields"] as const;

/** A dotted identifier inside an `eval` expression, which keeps the typed spelling. */
const DOTTED_TOKEN_RE = /[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+/g;

export interface PayloadFieldRef {
  /** The key the pipes will read off the row. */
  key: string;
  /** Which JSONB column it lives in. */
  column: "normalizedPayload" | "rawPayload";
  /** The dotted path inside that column. */
  path: string;
}

/** One value out of a payload object by dotted path, array members included. */
export function readPayloadPath(payload: unknown, path: string): unknown {
  if (payload == null || typeof payload !== "object") return undefined;
  let cur: any = payload;
  for (const part of path.split(".")) {
    if (cur == null) return undefined;
    if (Array.isArray(cur) && /^\d+$/.test(part)) {
      // A numeric segment indexes the array, as PostgreSQL's `#>` does — the
      // field table's pivot on `dns.answers.0.data` read property "0" of every
      // answer and matched nothing on the historical tiers (Q12).
      cur = cur[Number(part)];
      continue;
    }
    if (Array.isArray(cur)) {
      // A member-wise read of an array of objects, which is how the engine's own
      // JSONB predicates treat `np.<path>` over an array node.
      // Own members of object elements only — an array element has no named
      // members (`["a","b"].length` is not a field), and PostgreSQL's reading
      // (exqlDocumentPathSql.ts) takes object elements only (Q12).
      const vals = cur.map((x) => (x != null && typeof x === "object" && !Array.isArray(x) && Object.hasOwn(x, part) ? x[part] : undefined)).filter((v) => v !== undefined);
      if (vals.length === 0) return undefined;
      cur = vals.length === 1 ? vals[0] : vals;
      continue;
    }
    if (typeof cur !== "object") return undefined;
    // Own keys only: `np.constructor` is not a field of any document.
    cur = Object.hasOwn(cur, part) ? cur[part] : undefined;
  }
  return cur;
}

/**
 * The payload keys a pipeline reads, under the NORMALIZED name only
 * (`np.host.name`), whatever spelling the query used.
 *
 * Not both spellings. Hydrating `host.name` as well looked friendlier and was
 * wrong: a pipe that WRITES the field (`replace host.name s/-/_/`) updates the
 * normalized key, and the stale typed key then won the `table`/`fields`
 * projection, which reads `row[f] ?? row[normalizeField(f)]` — so the pipe
 * appeared to do nothing. One key, one value. Everything that reads a field
 * already resolves through normalizeField first: the projections above, and the
 * expression parser's field lookup.
 */
export function payloadFieldRefs(
  pipes: ReadonlyArray<{ type: string; args: any }>,
  normalizeField: (field: string) => string,
): PayloadFieldRef[] {
  const out = new Map<string, PayloadFieldRef>();
  const consider = (raw: unknown): void => {
    if (typeof raw !== "string" || !raw.includes(".")) return;
    for (const name of [raw, normalizeField(raw)]) {
      const column = name.startsWith("np.") ? "normalizedPayload" as const
        : name.startsWith("rp.") ? "rawPayload" as const : null;
      if (!column) continue;
      const path = name.slice(3);
      if (!path) continue;
      if (!out.has(name)) out.set(name, { key: name, column, path });
    }
  };
  for (const p of pipes) {
    const a = p.args ?? {};
    for (const k of FIELD_ARGS) consider(a[k]);
    for (const k of FIELD_LIST_ARGS) if (Array.isArray(a[k])) for (const f of a[k]) consider(f);
    for (const fn of (Array.isArray(a.fns) ? a.fns : [])) consider(fn?.field);
    if (p.type === "eval" && typeof a.expression === "string") {
      for (const tok of a.expression.match(DOTTED_TOKEN_RE) ?? []) consider(tok);
    }
  }
  return [...out.values()];
}

/**
 * Copy the referenced payload values onto each row.
 *
 * Returns the SAME array when there is nothing to do, so the ordinary query
 * pays nothing. A row is replaced, not mutated, only when at least one value is
 * actually present — a caller may hold the original rows (the analysis basis,
 * the tier merges) and must not see them change shape for nothing.
 */
export function hydratePayloadFields(rows: any[], refs: ReadonlyArray<PayloadFieldRef>): any[] {
  if (refs.length === 0 || rows.length === 0) return rows;
  return rows.map((r) => {
    if (r == null || typeof r !== "object") return r;
    let add: Record<string, unknown> | null = null;
    for (const ref of refs) {
      if (r[ref.key] !== undefined) continue;
      const v = readPayloadPath(r[ref.column], ref.path);
      if (v === undefined) continue;
      (add ??= {})[ref.key] = v;
    }
    return add ? { ...r, ...add } : r;
  });
}

/**
 * Is this field a payload path SQL can aggregate?
 *
 * fieldSqlExpr() turns `np.<path>` into `normalized_payload #>> '{…}'` and
 * safeField() passes such a name through, so the SQL aggregation builder is
 * perfectly able to aggregate one. Both of its `isDbField` gates required the
 * name to be in SECURITY_LOG_DB_FIELDS, which no payload path is — and the
 * fallbacks were silent and WRONG rather than refusing:
 *
 *     | stats dc(host.name) by level                 dc_level: 1   (the GROUP field)
 *     | stats avg(http.response.status_code) by level   count: 26  (a row count)
 *
 * Both answered a different question under a label that looked like the one
 * asked. The router already assumed SQL could do it — hasNonDbFnField exempts
 * `np.`/`rp.` from forcing the in-memory path — so the two halves disagreed.
 */
export function isAggregatableJsonbPath(field: string | undefined): boolean {
  if (!field) return false;
  if (!field.startsWith("np.") && !field.startsWith("rp.")) return false;
  return /^[a-zA-Z_][a-zA-Z0-9_.]{0,200}$/.test(field.slice(3));
}

/**
 * A JSONB extraction wrapped for a NUMERIC aggregate.
 *
 * `#>>` yields text, so `avg(normalized_payload #>> '{…}')` is
 * `avg(text)` — which Postgres refuses, and the aggregation path's catch then
 * falls back to count(*). The cast is guarded rather than bare: a payload field
 * is whatever the sender put there, and one non-numeric value in the matched set
 * would otherwise turn the whole aggregate into a row count. Non-numeric values
 * become NULL and are skipped by the aggregate, which is what a numeric column
 * with NULLs already does.
 */
export function jsonbNumericExpr(sqlExpr: string): string {
  return `(CASE WHEN (${sqlExpr}) ~ '^-?[0-9]+(\\.[0-9]+)?$' THEN (${sqlExpr})::numeric END)`;
}

/**
 * Where a dotted identifier ENDS in an expression — the field-versus-concat call.
 *
 * `.` is this grammar's string-concatenation operator (SPL-style), and the
 * expression tokenizer stopped an identifier at `\w`, so `eval h = host.name`
 * parsed as `host` CONCAT `name`. Neither resolved to a column, so both became
 * their own names and `h` was the literal string "hostname" — on every row,
 * labelled as the analyst's field. `eval hp = host.name + "/" + process.name`
 * gave "hostname/cmd.exename", mixing a real payload value with a word.
 *
 * The ambiguity is settled by what RESOLVES: the longest dotted prefix the
 * engine recognizes as a field wins; if none does, only the first segment is
 * taken and the `.` goes back to being concatenation, so `user . "x"` and
 * `a.b` (where `a.b` is nothing) behave exactly as before. A dot is only
 * considered part of a name when a letter or `_` follows it, which leaves
 * numbers and quoted strings alone.
 */
export function dottedFieldEnd(
  expr: string, start: number, firstSegmentEnd: number, isField: (name: string) => boolean,
): number {
  let end = firstSegmentEnd;
  let j = firstSegmentEnd;
  while (j < expr.length && expr[j] === "." && /[A-Za-z_]/.test(expr[j + 1] ?? "")) {
    let k = j + 1;
    while (k < expr.length && /\w/.test(expr[k])) k++;
    if (isField(expr.slice(start, k))) end = k;
    j = k;
  }
  return end;
}
