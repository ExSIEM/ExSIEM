/**
 * `sort <field> | head N` over a field that is not a database column answered
 * with the N NEWEST rows in sorted order, not the top N.
 *
 * The SQL fetch is limited to what the query asked for — `head 10` fetches 10
 * rows — and `ORDER BY` is only pushed down for a real column. A sort key the
 * database cannot order by (`riskScore` from `| risk`, an `| eval` field, a
 * `np.*` payload path) is therefore applied IN MEMORY, to whichever rows the
 * fetch happened to return: the 10 most recent. Measured against 40 rows of 4
 * hosts, 10 each:
 *
 *     | sort host.name desc | table host.name | head 4
 *        →  web01, jump-01, fin-ws-07, dc-01      (the 4 newest, then sorted)
 *     | sort host.name desc | table host.name
 *        →  web01 ×10, …                          (correct, because no `head`)
 *
 * `| risk | sort riskScore desc | head 10` — "the ten riskiest events" — has
 * exactly this shape, and it is the first thing an analyst asks for after a
 * risk pipe. The answer was the ten most recent events ranked among themselves,
 * which is a plausible-looking list of the wrong rows.
 *
 * The fetch now draws a POOL for such a sort, the same way a computed `dedup`
 * already does, and the ordering is applied to that. A pool is bounded, so when
 * it is full and more rows matched, the result says so rather than implying the
 * extreme is global — the one thing that cannot be fixed by fetching more.
 *
 * Pinned by tests/exql-computed-sort-is-not-the-newest-n.test.ts.
 */

/**
 * The warning for a computed sort whose pool was saturated.
 *
 * Returns null when the pool held every matching row, which is the common case:
 * the ordering is then exact and there is nothing to say.
 */
export function computedSortSampleWarning(
  field: string, sorted: number, matched: number,
): string | null {
  if (!(matched > sorted)) return null;
  return `Sorted by "${field}" in memory: it is not a database column, so the ordering was ` +
    `applied to ${sorted.toLocaleString()} of the ${matched.toLocaleString()} matching rows ` +
    `(the most recent ones). The top and bottom of this result are the extremes of that ` +
    `sample, not of the whole match set — narrow the time range, or sort by a column.`;
}
