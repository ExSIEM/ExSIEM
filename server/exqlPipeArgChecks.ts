/**
 * Pipe arguments the engine used to accept and quietly not honour.
 *
 * Found by sending 55 malformed queries to the search API (2026-12-23). These
 * answered 200 with a result for a different question:
 *
 *   timechart span=banana count      hourly buckets, as if no span were given
 *   timechart span=0s count          one-minute buckets
 *   eval x =                         no rows
 *   join source=nosuch on sourceIp   a 12-second keyword search for the word
 *                                    "nosuch", then every row unjoined
 *   alerts | join source=logs …      every alert, unjoined (a shipped example)
 *
 * An analyst who mistypes a span reads a chart of something else. Each is now
 * an argument error: HTTP 400 from the search routes with the reason, and a
 * warning on a result from any other caller.
 *
 * tests/a-computed-grouping-counts-every-row.test.ts §1.
 */
import { VIRTUAL_SOURCE_FAMILIES } from "./exqlVirtualSources";
import { NON_LOG_SOURCES } from "./exqlGroupKeyWarnings";

/**
 * Rows read from the right-hand source of a `join source=X`. It was the source's
 * default page (1,000 rows, newest first), so a tenant with more alerts than that
 * joined against some of them and said nothing.
 */
export const JOIN_RIGHT_ROWS = 10_000;

/** A source a `join source=` may name: a first-class source or a log family. */
export function isJoinableSource(name: string): boolean {
  const n = name.toLowerCase();
  return n === "logs" || NON_LOG_SOURCES.has(n) || `_virtual_${n}` in VIRTUAL_SOURCE_FAMILIES;
}

/** Log columns that hold text — a numeric statistic over one of them has nothing to compute. */
const TEXT_LOG_COLUMNS = new Set(["source", "level", "message", "sourceIp", "destinationIp", "src", "dst", "protocol", "action", "user",
  "category", "tenantId", "storageTier", "id", "sourceAgentType", "sourceAgentId", "ingestBatchId", "aiTriageModel"]);

/** A statistic that can be written with no field: only a count is one. */
const BARE_STATISTIC = /^count$/i;
/** Statistics of a field's values: they have nothing to work on without one. */
const NEEDS_A_FIELD = /^(?:sum|avg|mean|min|max|median|mode|stddev|std|variance|range|values|list|first|last|sumsq|dc|distinct|distinct_count|p\d{1,3})$/i;

/**
 * The argument problems of one pipe segment (`cmd` is its first word,
 * lower-cased; `source` is what the query reads).
 */
export function pipeArgProblems(cmd: string, segment: string, source = "logs"): string[] {
  const seg = segment.replace(/"[^"]*"|'[^']*'/g, '""');
  const out: string[] = [];
  if (cmd === "timechart") {
    const span = /\bspan\s*=\s*(\S*)/i.exec(seg)?.[1];
    if (span !== undefined) {
      const m = /^(\d+)(w|d|h|m|s)$/i.exec(span);
      if (!m) out.push(`timechart: span "${span}" is not a span — write a whole number and a unit: span=30s, 5m, 1h, 1d, 1w`);
      else if (Number(m[1]) === 0) out.push(`timechart: span "${span}" is zero — the smallest bucket is span=1m`);
    }
  }
  if (cmd === "timechart") {
    // What is charted: nothing (a count), `count`, or sum/avg/min/max of a field.
    // Anything else was read as a count and drawn as though it were the thing asked for.
    const what = seg.replace(/^\s*timechart\b/i, "").replace(/\bspan\s*=\s*\S*/i, "").replace(/\sby\s[\s\S]*$/i, "").trim();
    const m = /^(sum|avg|min|max)\(\s*([\w.]+)\s*\)$/i.exec(what);
    if (what !== "" && !/^count$/i.test(what) && !m) {
      out.push(`timechart: "${what}" is not something it charts — it draws a count, or the sum, avg, min or max of a field: timechart span=1h avg(bytes)`);
    } else if (m && source === "logs" && TEXT_LOG_COLUMNS.has(m[2])) {
      out.push(`timechart: ${m[1].toLowerCase()}(${m[2]}) — ${m[1].toLowerCase()} works on numbers and ${m[2]} is text, so every bucket would be empty. To chart how many: timechart span=1h count by ${m[2]}`);
    }
  }
  if (cmd === "stats") {
    // A word that is not a statistic, written without brackets, was read as `count`:
    // `stats blah by category` answered with counts under the heading "count".
    const body = seg.replace(/^\s*stats\b/i, "").replace(/\sby\s[\s\S]*$/i, "");
    const rest = body.replace(/\b[A-Za-z_]\w*\s*\([^)]*\)/g, " ").replace(/\bas\s+\w+/gi, " ").split(/[\s,]+/).filter(Boolean);
    for (const w of rest) {
      if (BARE_STATISTIC.test(w)) continue;
      out.push(NEEDS_A_FIELD.test(w)
        ? `stats: ${w.toLowerCase()} needs a field — ${w.toLowerCase()}(bytes). Without one it would have been read as a count`
        : `stats: "${w}" is not a statistic — it would have been read as a count. Write count, or a function of a field such as sum(bytes), avg(bytes), dc(user)`);
    }
  }
  if (cmd === "stats" && source === "logs") {
    // min/max/sum/avg read numbers. Over a text column every value is dropped and
    // the statistic came back 0 — `stats min(user) as lo by category` answered
    // "0" for a user name, on every tier (EXSIEM-121-04). A made-up number is
    // worse than a refusal that says what to write instead.
    for (const m of seg.matchAll(/\b(min|max|sum|avg|mean|median|stddev|variance|range)\(\s*([\w.]+)\s*\)/gi)) {
      if (!TEXT_LOG_COLUMNS.has(m[2])) continue;
      const fn = m[1].toLowerCase();
      out.push(`stats: ${fn}(${m[2]}) — ${fn} works on numbers and ${m[2]} is text, so the answer would be a made-up 0. ` +
        (fn === "min" || fn === "max"
          ? `For the ${fn === "min" ? "first" : "last"} ${m[2]} in order: stats count by ${m[2]} | sort ${m[2]} ${fn === "min" ? "asc" : "desc"} | head 1`
          : `To count distinct values: stats dc(${m[2]})`));
    }
  }
  if (cmd === "eval") {
    const body = segment.replace(/^\s*eval\b/i, "").trim();
    if (!/^[\w.]+\s*=\s*\S/.test(body)) out.push(`eval: needs a field name and an expression — eval total = bytesIn + bytesOut`);
  }
  if (cmd === "join") {
    const src = /\bsource\s*=\s*([\w:.-]+)/i.exec(seg)?.[1];
    // The right-hand rows are fetched for a logs query only; on any other source
    // the join found nothing to join and returned every row unjoined.
    if (src !== undefined && NON_LOG_SOURCES.has(source)) {
      out.push(`join: a ${source} query cannot be joined — start from the logs and join the other way: logs | join source=${source} on sourceIp keep …`);
    } else if (src !== undefined && !isJoinableSource(src)) {
      out.push(`join: "${src}" is not a source — join source=logs, alerts, offenses, iocs, assets, rules, users, agents, or a log family such as auth or firewall`);
    }
  }
  return out;
}

/**
 * `join`: add `join_<field>` from the right-hand row whose key matches.
 *
 * Moved here from exqlEngine.ts so it can run in two places. It ran only AFTER
 * the in-memory statistics, so in `join source=alerts on sourceIp keep severity
 * | count by join_severity` the count grouped rows that had not been joined
 * yet — one group, no value — and the join then ran on that aggregated row,
 * found the right-hand row with an empty key, and wrote ITS severity into the
 * group: `join_severity: critical, count: 50000`, for a tenant where most
 * events have no alert at all. A `where join_severity is_not_null` before the
 * count dropped every row. The engine now joins before an aggregate that
 * follows the join.
 */
export function applyJoinPipe(rows: any[], pipe: { args: any }): any[] {
  const { onField, keepFields, rightRows } = pipe.args;
  if (!Array.isArray(rightRows) || rightRows.length === 0) return rows;
  const rightIndex = new Map<string, any>();
  for (const rr of rightRows) {
    const key = rr[onField];
    // A right-hand row with no key matches nothing; it used to match every row that had none.
    if (key == null || key === "") continue;
    if (!rightIndex.has(String(key))) rightIndex.set(String(key), rr);
  }
  return rows.map((r) => {
    const left = r[onField];
    const match = left == null || left === "" ? undefined : rightIndex.get(String(left));
    if (!match) return r;
    const enrichment: Record<string, any> = {};
    const fields: string[] = keepFields?.length ? keepFields : Object.keys(match);
    for (const f of fields) if (f !== onField) enrichment[`join_${f}`] = match[f];
    return { ...r, ...enrichment };
  });
}

/** True when `pipe` is a join written before the query's first aggregate. */
export function joinPrecedesAggregate(pipes: readonly { type: string }[], pipe: { type: string }): boolean {
  const agg = pipes.findIndex((p) => p.type === "stats" || p.type === "top" || p.type === "rare" || p.type === "count" || p.type === "multistats");
  return pipe.type === "join" && agg >= 0 && pipes.indexOf(pipe) < agg;
}
