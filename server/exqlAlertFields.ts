/**
 * The fields the `alerts` and `offenses` executors can compile, and the
 * column predicates they share.
 *
 * Both executors build their SQL from a narrow if-else chain. A field outside
 * it used to be dropped without a word — `alerts user:jdoe` and
 * `alerts mitre:T1059` returned every alert in the tenant, `offenses host:x`
 * every offense. The executors now refuse such a field with
 * ExQLUnsupportedFieldError (the EXQL-BLADE-001 rule the other non-log
 * sources already follow), and these lists are what they check against.
 *
 * User and host are deliberately not on the alerts list: an alert's row has no
 * user or host column, and its metadata does not record them the same way from
 * one detector to the next, so a filter on them would be a guess. A keyword
 * (`alerts jdoe`) searches the title and description instead, and the refusal
 * says so.
 */
import { sql, eq, ilike } from "drizzle-orm";
import { escapeLike } from "./storage";
import { normalizeField } from "./exqlExpr";

export const ALERTS_WHERE_FIELDS: ReadonlySet<string> = new Set([
  "severity", "level", "status", "category", "message", "title", "assignedTo", "source",
  "sourceIp", "destinationIp", "mitreTechnique", "threatScore", "confidenceScore",
]);
export const OFFENSES_WHERE_FIELDS: ReadonlySet<string> = new Set([
  "severity", "status", "source", "category", "title", "assignedTo", "message", "riskScore",
  "sourceIp", "destinationIp",
]);

/**
 * The name a filter has on this source. A `field op value` predicate is read
 * through the log schema, so `mitreTechnique=T1059` arrives as
 * np.threat.technique.id (the typed name in rawField when the parser kept it);
 * the alerts and offenses rows know only the typed name.
 */
export function ownField<F extends { field: string; rawField?: string }>(f: F, source: "alerts" | "offenses"): F {
  const allowed = source === "alerts" ? ALERTS_WHERE_FIELDS : OFFENSES_WHERE_FIELDS;
  if (allowed.has(f.field)) return f;
  if (f.rawField && allowed.has(f.rawField)) return { ...f, field: f.rawField };
  // A flat base comparison keeps no rawField: find the row's name the schema renamed.
  const mine = [...allowed].find((name) => normalizeField(name) === f.field);
  return mine ? { ...f, field: mine } : f;
}

/** The refusal text for a field `source` cannot filter on, or null when every field is supported. */
export function unsupportedFieldRefusal(source: "alerts" | "offenses", filters: { field: string; rawField?: string }[]): { field: string; message: string; supported: string[] } | null {
  const allowed = source === "alerts" ? ALERTS_WHERE_FIELDS : OFFENSES_WHERE_FIELDS;
  const bad = filters.map((f) => ownField(f, source)).find((f) => !allowed.has(f.field));
  if (!bad) return null;
  const field = bad.field, shown = (bad.rawField ?? field).replace(/^_/, "");
  const supported = [...allowed].filter((f) => f !== "level");
  return {
    field,
    supported,
    message: `Unsupported field "${shown}" for the ${source} source — it would have been ignored and every ${source === "alerts" ? "alert" : "offense"} returned. ` +
      `Supported fields: ${supported.join(", ")}. To find a name or host in the title or description, search it as a keyword (${source} jdoe).`,
  };
}

export function isNegLike(op: string): boolean {
  return op === "not_contains" || op === "not_ilike" || op === "!=";
}
// Exact eq / NULL-inclusive not-equal for enum-ish columns (status, severity, category=).
export function sourceEq(col: any, value: string, op: string): any {
  return op === "!=" ? sql`(${col} IS NULL OR ${col} <> ${value})` : eq(col, value as any);
}
// Substring contains / NULL-inclusive NOT-contains for free-text columns.
export function sourceLike(col: any, value: string, op: string): any {
  const pat = `%${escapeLike(value)}%`;
  return isNegLike(op) ? sql`(${col} IS NULL OR ${col} NOT ILIKE ${pat})` : ilike(col, pat);
}
// IN / NULL-inclusive NOT IN over a value set.
export function sourceInList(col: any, values: string[], op: string): any {
  const uniq = [...new Set(values.map(v => v.trim()).filter(v => v.length))];
  if (!uniq.length) return op === "not_in" ? sql`1=1` : sql`1=0`;
  const list = sql.join(uniq.map(v => sql`${v}`), sql`, `);
  return op === "not_in" ? sql`(${col} IS NULL OR ${col} NOT IN (${list}))` : sql`${col} IN (${list})`;
}

/**
 * A MITRE technique against a text[] column. `contains` (what `mitre:T1059`
 * parses to) matches sub-techniques too (T1059.001); `=` is the exact id. Both
 * ignore case. The negated forms hold for an alert with no techniques at all.
 */
export function mitreTechniqueCond(col: any, value: string, op: string): any {
  const v = value.trim();
  if (op === "in" || op === "not_in") {
    const ids = v.split(",").map((s) => s.trim()).filter(Boolean);
    const any = ids.length ? sql.join(ids.map((id) => sql`upper(t) = upper(${id})`), sql` OR `) : sql`false`;
    const hit = sql`EXISTS (SELECT 1 FROM unnest(${col}) AS t WHERE ${any})`;
    return op === "in" ? hit : sql`NOT ${hit}`;
  }
  const exact = op === "=" || op === "!=";
  const hit = exact
    ? sql`EXISTS (SELECT 1 FROM unnest(${col}) AS t WHERE upper(t) = upper(${v}))`
    : sql`EXISTS (SELECT 1 FROM unnest(${col}) AS t WHERE t ILIKE ${`%${escapeLike(v)}%`})`;
  return isNegLike(op) ? sql`NOT ${hit}` : hit;
}

/** A numeric comparison on a nullable score column; a non-number is refused rather than ignored. */
export function scoreCond(col: any, field: string, value: string, op: string): any {
  const n = Number(String(value).trim());
  if (!Number.isFinite(n) || String(value).trim() === "") {
    throw new Error(`${field} compares numbers — "${value}" is not one (e.g. ${field} >= 80)`);
  }
  switch (op) {
    case ">": return sql`${col} > ${n}`;
    case "<": return sql`${col} < ${n}`;
    case ">=": return sql`${col} >= ${n}`;
    case "<=": return sql`${col} <= ${n}`;
    case "!=": return sql`(${col} IS NULL OR ${col} <> ${n})`;
    case "=": return sql`${col} = ${n}`;
    default: throw new Error(`${field} takes =, !=, <, <=, > or >= (not "${op}")`);
  }
}

/**
 * A keyword OR (`alerts mimikatz OR powershell` parses to message in
 * "mimikatz|powershell") over the row's text columns: any term in any column.
 * not_in excludes every term from every column, NULL-inclusively. The `in`
 * value used to be searched for as one literal string, pipe and all.
 */
export function textAnyOf(cols: any[], value: string, op: "in" | "not_in"): any {
  const terms = [...new Set(String(value).split("|").map((t) => t.trim()).filter(Boolean))];
  if (!terms.length) return op === "in" ? sql`1=0` : sql`1=1`;
  const conds = terms.flatMap((t) => cols.map((c) => sourceLike(c, t, op === "in" ? "contains" : "not_contains")));
  return sql`(${sql.join(conds.map((c) => sql`(${c})`), op === "in" ? sql` OR ` : sql` AND `)})`;
}

type RowFilter = { field: string; rawField?: string; value?: any; fieldRef?: boolean };
type RowPipe = { type: string; args: any };

/** Field names a pipe creates (eval, rex, eventstats …), which a later `where` may test in memory. */
function producedFieldNames(pipes: RowPipe[]): Set<string> {
  const out = new Set<string>();
  for (const p of pipes) {
    for (const k of ["as", "fnAlias", "name"]) if (typeof p.args?.[k] === "string") out.add(p.args[k]);
    if (p.type === "eventstats" || p.type === "streamstats") out.add(p.args?.fnField ? `${p.args.fn || "count"}_${p.args.fnField}` : "count");
    if (p.type === "rex" || p.type === "extract") {
      for (const m of String(p.args?.pattern ?? "").replace(/\(\?P</g, "(?<").matchAll(/\(\?<(\w+)>/g)) out.add(m[1]);
    }
  }
  return out;
}

/**
 * Splits an alerts/offenses query's conditions three ways. Base filters and
 * `where` clauses on the row's own fields are compiled to SQL (`sqlPipes`) and
 * taken out of `restPipes`, so the in-memory pass after the fetch does not
 * test them a second time against a row that has no `message` or
 * `np.threat.technique.id` key — it dropped every match of
 * `alerts mimikatz OR severity=low` but the low ones. A `where` on a field an
 * eval or rex creates stays in `restPipes`, for that pass. Anything else is the
 * refusal.
 */
export function planRowConditions<P extends RowPipe>(source: "alerts" | "offenses", filters: RowFilter[], pipes: P[]): {
  refusal: ReturnType<typeof unsupportedFieldRefusal>; sqlPipes: P[]; restPipes: P[];
} {
  const allowed = source === "alerts" ? ALERTS_WHERE_FIELDS : OFFENSES_WHERE_FIELDS;
  const made = producedFieldNames(pipes);
  const computed = (f: RowFilter) => made.has(f.field) || (!!f.rawField && made.has(f.rawField)) || (!!f.fieldRef && made.has(String(f.value)));
  const own = (f: RowFilter) => allowed.has(ownField(f, source).field) && !computed(f);
  const sqlPipes: P[] = [], restPipes: P[] = [], unknown: RowFilter[] = filters.filter((f) => !allowed.has(ownField(f, source).field));
  // A `where` after the aggregate that names none of the row's fields filters
  // the aggregate's output (`count by severity | where count > 5`): it is
  // neither a row condition nor an unknown field. executeAggregation applies it.
  const aggAt = pipes.findIndex((p) => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
  for (const [i, p] of pipes.entries()) {
    const legs: RowFilter[] = p.type === "where" ? [p.args] : p.type === "where_or" ? (p.args?.orGroups ?? []).flat() : [];
    if (!legs.length) { restPipes.push(p); continue; }
    if (legs.every(own)) { sqlPipes.push(p); continue; }
    if (p.type === "where" && aggAt >= 0 && i > aggAt && !own(legs[0])) { restPipes.push(p); continue; }
    unknown.push(...legs.filter((f) => !own(f) && !computed(f)));
    restPipes.push(p);
  }
  return { refusal: unsupportedFieldRefusal(source, unknown), sqlPipes, restPipes };
}

/** `name:value` on an alert or offense, for the names the logs shortcuts do not cover (`status:new`, `title:x`, `assignee:bob`). */
const ROW_COLON_NAMES: Record<string, string> = {
  status: "status", severity: "severity", sev: "severity", title: "title", category: "category", source: "source",
  assignee: "assignedTo", assignedto: "assignedTo", mitre: "mitreTechnique", technique: "mitreTechnique",
  threatscore: "threatScore", confidence: "confidenceScore", confidencescore: "confidenceScore", risk: "riskScore", riskscore: "riskScore",
};
const EXACT_ROW_FIELDS = new Set(["status", "severity", "threatScore", "confidenceScore", "riskScore"]);
type RowAtomFilter = { field: string; operator: string; value: string; anywhere?: boolean };
const rowText = (value: string): RowAtomFilter[] => [{ field: "message", operator: "contains", value, anywhere: true }];

/**
 * One atom of an alerts/offenses base. A word is text in the title or
 * description — `alerts failed` and `alerts powershell` used to vanish, the
 * words being log families these rows do not have, and listed every alert. A
 * `name:value` naming the row's own field is that field (`status:new` used to
 * be stripped as an HTTP status that was not a number); any other is read as
 * the logs shortcut when that names a real field (`ip:`, `src:`, `host:` —
 * the executor refuses what the row does not carry), else as text.
 */
export function readRowAtom<T>(text: string, viaLogs: () => T): T | RowAtomFilter[] {
  const quoted = text.match(/^(["'])(.*)\1$/);
  if (quoted) return rowText(quoted[2]);
  // `high:`, `crit:` — the severity words the logs pass strips as levels.
  const sev = text.match(/^(crit(?:ical)?|high|med(?:ium)?|low|info(?:rmational)?):$/i)?.[1].toLowerCase();
  if (sev) return [{ field: "severity", operator: "=", value: ({ crit: "critical", med: "medium", info: "informational" } as Record<string, string>)[sev] ?? sev }];
  if (!/^@?[\w.-]+:/.test(text)) return rowText(text);
  // A name the row owns is its field — read through the logs shortcuts first,
  // `title:RDP` lost "RDP" to the RDP log family.
  const m = text.match(/^([\w.]+):(.+)$/);
  const field = m ? ROW_COLON_NAMES[m[1].toLowerCase()] : undefined;
  if (m && field) {
    const cmp = m[2].match(/^(>=|<=|!=|>|<|=)?(.+)$/)!;
    return [{ field, operator: cmp[1] ?? (EXACT_ROW_FIELDS.has(field) ? "=" : "contains"), value: cmp[2] }];
  }
  const lr = viaLogs() as unknown;
  const real = (f: RowAtomFilter) => !f.field.startsWith("_virtual_") && !(f.field === "message" && f.anywhere && f.value === text);
  if (lr && typeof lr === "object" && !Array.isArray(lr)) return lr as T;            // { anyOf } — an ip: either-end pair
  if (Array.isArray(lr) && lr.length > 0 && (lr as RowAtomFilter[]).every(real)) return lr as T;
  return rowText(text);
}
