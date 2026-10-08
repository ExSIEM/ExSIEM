/**
 * Case search: a small query language over the case record and everything
 * hanging off it.
 *
 * WHY. `GET /api/cases?search=` matched the title, the description and the id.
 * Everything an analyst actually remembers about a case lives somewhere else —
 * in the comment where somebody wrote "escalated to IR", in the evidence record
 * that names mimikatz, in the filename of the .eml that started it, in the
 * answer that came back from the asset owner, in the Jira key. None of that was
 * reachable, so "find me the case where we saw powershell -enc" meant opening
 * cases one at a time.
 *
 * WHAT IT ACCEPTS
 *
 *     powershell                       bare text: the case row AND its children
 *     "failed logon"                   a phrase
 *     status:open assignee:me          field terms, implicitly AND-ed
 *     severity>=high score>=75         ordered enums and numbers compare
 *     created:<7d due:<4h              relative ages: 7d, 24h, 2w, 30m
 *     tag:ransomware -tag:test         `-` negates any term
 *     status:open OR status:pending    OR binds tighter than the implicit AND
 *     is:unassigned has:ticket         state and existence shorthands
 *     comment:"escalated to IR"        inside the timeline
 *     file:.eml ticket:SEC-1042        inside attachments, inside ticket links
 *
 * THREE RULES IT HOLDS TO.
 *
 * 1. EVERY VALUE IS A BOUND PARAMETER. Nothing the caller types is
 *    concatenated into SQL — field names are resolved against a fixed catalog
 *    and values go through Drizzle's parameter binding, LIKE wildcards escaped.
 * 2. AN UNKNOWN FIELD IS AN ERROR, NOT A SILENT FULL-TEXT FALLBACK. Treating
 *    `assigne:me` (typo) as the phrase "assigne:me" returns zero rows and tells
 *    the analyst their filter found nothing, which is a lie about the estate.
 *    It comes back as a named error instead.
 * 3. THE VOCABULARY IS SHARED. Fields come from shared/caseQueryFields.ts, the
 *    same list the search bar completes from, so the UI cannot suggest a token
 *    the parser rejects.
 *
 * #StumpIndustriesLLC;)
 */
import { sql, type SQL } from "drizzle-orm";
import {
  CASE_QUERY_FIELDS, CASE_SEVERITY_ORDER, CASE_STATUS_VALUES,
  CASE_DISPOSITION_VALUES, CASE_IS_VALUES, CASE_HAS_VALUES,
  resolveCaseField, type CaseQueryField,
} from "@shared/caseQueryFields";
import { escapeLike } from "./storage";

// ── limits ───────────────────────────────────────────────────────────────────
/** Terms per query. A query longer than this is a paste, not a search. */
export const MAX_TERMS = 32;
/** One term's value. Longer than this cannot be a useful substring. */
export const MAX_VALUE_CHARS = 200;
/** The whole query string. */
export const MAX_QUERY_CHARS = 2000;

// ── parsing ──────────────────────────────────────────────────────────────────

export type CaseOp = ":" | ">" | ">=" | "<" | "<=";

export interface CaseTerm {
  /** Canonical field name, or null for a bare text term. */
  field: string | null;
  op: CaseOp;
  value: string;
  negated: boolean;
  /** True when the value arrived inside quotes — kept as one phrase. */
  phrase: boolean;
}

export interface ParsedCaseQuery {
  /** AND-ed groups; each group is OR-ed internally. */
  groups: CaseTerm[][];
  errors: string[];
  /** Bare text terms, for the UI to highlight in results. */
  text: string[];
}

/** Split on whitespace, keeping quoted runs together. */
function tokenize(input: string): string[] {
  const out: string[] = [];
  let buf = "";
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (quote) {
      if (ch === quote) { quote = null; buf += "\u0000"; }   // mark: this was quoted
      else buf += ch;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; buf += "\u0000"; continue; }
    if (/\s/.test(ch)) { if (buf) { out.push(buf); buf = ""; } continue; }
    buf += ch;
  }
  if (buf) out.push(buf);
  return out;
}

export function parseCaseQuery(input: string): ParsedCaseQuery {
  const errors: string[] = [];
  const text: string[] = [];
  const groups: CaseTerm[][] = [];

  const raw = (input ?? "").slice(0, MAX_QUERY_CHARS);
  const tokens = tokenize(raw);
  let pendingOr = false;
  let count = 0;

  for (const tok of tokens) {
    if (/^or$/i.test(tok)) {
      if (groups.length === 0) { errors.push("A query cannot start with OR."); continue; }
      pendingOr = true;
      continue;
    }
    if (/^and$/i.test(tok)) continue;      // implicit anyway; accepted for readability

    if (++count > MAX_TERMS) { errors.push(`Too many terms — at most ${MAX_TERMS}.`); break; }

    let body = tok;
    let negated = false;
    if (body.startsWith("-") && body.length > 1) { negated = true; body = body.slice(1); }
    if (body.startsWith("NOT\u0000") || /^not$/i.test(body)) continue;

    // field OP value. The separator is whatever comes FIRST — looking for `:`
    // before `<` made `created:<7d` split at the `<`, leave "created:" as the
    // field head, fail to resolve it and fall through to a free-text search for
    // the literal string "created:<7d", which matched nothing and said so as if
    // the estate were empty.
    //
    // Both spellings are accepted after the name: `created:<7d` and `created<7d`,
    // `score>=75` and `score:>=75`.
    let field: string | null = null;
    let op: CaseOp = ":";
    let value = body;
    const sep = /[:<>]/.exec(body);
    if (sep && sep.index > 0) {
      const head = body.slice(0, sep.index);
      if (!head.includes("\u0000")) {                      // "a:b" is a phrase, not a field
        const f = resolveCaseField(head);
        if (f) {
          field = f.name;
          const rest = body.slice(sep.index);
          const m = /^:?(>=|<=|>|<)?/.exec(rest)!;
          op = (m[1] as CaseOp) ?? ":";
          value = rest.slice(m[0].length);
        } else if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(head)) {
          // Rule 2: a separator with an unknown head is a typo, not a phrase.
          errors.push(`Unknown field "${head}". Try one of: ${CASE_QUERY_FIELDS.slice(0, 6).map((x) => x.name).join(", ")}…`);
          field = "\u0001invalid";
        }
      }
    }
    if (field === "\u0001invalid") { pendingOr = false; continue; }

    const phrase = value.includes("\u0000");
    value = value.replace(/\u0000/g, "").slice(0, MAX_VALUE_CHARS);
    if (!value) {
      if (field) errors.push(`"${field}" was given no value.`);
      pendingOr = false;
      continue;
    }
    if (!field) text.push(value);

    const term: CaseTerm = { field, op, value, negated, phrase };
    if (pendingOr && groups.length > 0) groups[groups.length - 1].push(term);
    else groups.push([term]);
    pendingOr = false;
  }

  if (pendingOr) errors.push("A query cannot end with OR.");
  return { groups, errors, text };
}

// ── compiling ────────────────────────────────────────────────────────────────

export interface CaseQueryContext {
  tenantId: string;
  /** Resolves `me`. Null means `me` matches nothing rather than everything. */
  userId?: string | null;
}

const like = (v: string) => `%${escapeLike(v)}%`;

/**
 * `7d` / `24h` / `2w` / `30m` / `90s` → the instant that long ago, or null.
 *
 * Computed in JS and bound as a timestamp rather than assembled into a
 * Postgres `interval`. The first draft built `(${n} || ' ' || ${unit})::interval`
 * from two bound parameters; it ran without error and matched nothing, because
 * the concatenation of two untyped parameters is not the interval it looks
 * like. A silently-empty result is the worst failure a search can have — the
 * analyst reads it as "no such case" — so the arithmetic happens here, where
 * it is one subtraction and a test can check the number.
 */
const RELATIVE_MS: Readonly<Record<string, number>> = {
  s: 1_000, m: 60_000, h: 3_600_000, d: 86_400_000, w: 604_800_000,
};
export function relativeCutoff(v: string, now: number = Date.now()): Date | null {
  const m = /^(\d{1,6})\s*(s|m|h|d|w)$/i.exec(v.trim());
  if (!m) return null;
  const n = Number(m[1]);
  const unit = RELATIVE_MS[m[2].toLowerCase()];
  if (!Number.isFinite(n) || n <= 0 || !unit) return null;
  return new Date(now - n * unit);
}

/** An absolute date, or null. */
function absoluteDate(v: string): Date | null {
  if (!/^\d{4}-\d{2}-\d{2}/.test(v)) return null;
  const d = new Date(v);
  return Number.isFinite(d.getTime()) ? d : null;
}

function dateTerm(col: SQL, op: CaseOp, value: string): SQL | null {
  const cutoff = relativeCutoff(value);
  if (cutoff) {
    // `<7d` reads as "younger than 7 days", which is what an analyst means.
    if (op === "<" || op === "<=" || op === ":") return sql`(${col} >= ${cutoff})`;
    return sql`(${col} < ${cutoff})`;
  }
  const abs = absoluteDate(value);
  if (abs) {
    if (op === ">") return sql`(${col} > ${abs})`;
    if (op === ">=") return sql`(${col} >= ${abs})`;
    if (op === "<") return sql`(${col} < ${abs})`;
    if (op === "<=") return sql`(${col} <= ${abs})`;
    const next = new Date(abs.getTime() + 86_400_000);
    return sql`(${col} >= ${abs} AND ${col} < ${next})`;   // a bare date means that day
  }
  if (/^(none|never|null)$/i.test(value)) return sql`(${col} IS NULL)`;
  if (/^(any|set)$/i.test(value)) return sql`(${col} IS NOT NULL)`;
  return null;
}

function numberTerm(col: SQL, op: CaseOp, value: string): SQL | null {
  const n = Number(value);
  if (!Number.isFinite(n)) return null;
  if (op === ">") return sql`(${col} > ${n})`;
  if (op === ">=") return sql`(${col} >= ${n})`;
  if (op === "<") return sql`(${col} < ${n})`;
  if (op === "<=") return sql`(${col} <= ${n})`;
  return sql`(${col} = ${n})`;
}

/** An ordered enum compares by position, so `severity>=high` is two values. */
function orderedTerm(col: SQL, op: CaseOp, value: string, order: readonly string[]): SQL | null {
  const i = order.indexOf(value.toLowerCase());
  if (i < 0) return null;
  const keep =
    op === ">" ? order.slice(i + 1) :
    op === ">=" ? order.slice(i) :
    op === "<" ? order.slice(0, i) :
    op === "<=" ? order.slice(0, i + 1) :
    [order[i]];
  if (keep.length === 0) return sql`(false)`;
  return sql`(${col} IN (${sql.join(keep.map((v) => sql`${v}`), sql`, `)}))`;
}

function userTerm(col: SQL, value: string, ctx: CaseQueryContext): SQL {
  if (/^(none|unassigned|nobody|null)$/i.test(value)) return sql`(${col} IS NULL)`;
  if (/^(any|someone)$/i.test(value)) return sql`(${col} IS NOT NULL)`;
  if (/^(me|self|mine)$/i.test(value)) {
    // Rule: with no signed-in id, `me` matches nothing. Matching everything
    // would quietly turn "my queue" into "the whole queue".
    return ctx.userId ? sql`(${col} = ${ctx.userId})` : sql`(false)`;
  }
  // An id, or a person found by email or name. Scoped to the caller's tenant:
  // resolving "nia" against every tenant's directory would let one tenant's
  // queue be filtered by another tenant's staff list, which is a small but real
  // disclosure. Columns are the ones `users` actually has — there is no
  // `username`, and a query against a column that does not exist is a 500 on
  // every deployment rather than a search.
  return sql`(${col} = ${value} OR ${col} IN (
    SELECT u.id FROM users u
     WHERE u.tenant_id = ${ctx.tenantId}
       AND (u.email ILIKE ${like(value)}
        OR COALESCE(u.first_name, '') ILIKE ${like(value)}
        OR COALESCE(u.last_name, '') ILIKE ${like(value)}
        OR TRIM(COALESCE(u.first_name, '') || ' ' || COALESCE(u.last_name, '')) ILIKE ${like(value)})
  ))`;
}

/** EXISTS over one child table, always tenant-scoped as well as case-scoped. */
function childExists(table: string, cols: string[], value: string, tenantId: string): SQL {
  const needle = like(value);
  const preds = cols.map((c) => sql`${sql.raw(`x.${c}`)} ILIKE ${needle}`);
  return sql`EXISTS (
    SELECT 1 FROM ${sql.raw(table)} x
     WHERE x.case_id = cases.id AND (x.tenant_id = ${tenantId} OR x.tenant_id IS NULL)
       AND (${sql.join(preds, sql` OR `)})
  )`;
}

const TAG_MATCH = (value: string) => sql`EXISTS (
  SELECT 1 FROM jsonb_array_elements_text(COALESCE(cases.tags, '[]'::jsonb)) t
   WHERE t ILIKE ${like(value)}
)`;

const SLA_BREACHED = sql`(cases.sla_deadline IS NOT NULL AND cases.sla_deadline < NOW() AND cases.status NOT IN ('resolved','closed'))`;
/**
 * "About to breach": inside four hours of the deadline, not yet past it, still
 * open. Exported so the personal-inbox SLA warning (server/userNotifications.ts)
 * warns on exactly the predicate the queue's `sla:at_risk` filter shows — one
 * definition, so the bell and the queue cannot disagree about who is at risk.
 */
export const SLA_AT_RISK = sql`(cases.sla_deadline IS NOT NULL AND cases.sla_deadline >= NOW() AND cases.sla_deadline < NOW() + INTERVAL '4 hours' AND cases.status NOT IN ('resolved','closed'))`;

function isTerm(value: string, ctx: CaseQueryContext): SQL | null {
  switch (value.toLowerCase()) {
    case "open": return sql`(cases.status = 'open')`;
    case "closed": return sql`(cases.status = 'closed')`;
    case "resolved": return sql`(cases.status IN ('resolved','closed'))`;
    case "active": return sql`(cases.status NOT IN ('resolved','closed'))`;
    case "assigned": return sql`(cases.assigned_to IS NOT NULL)`;
    case "unassigned": return sql`(cases.assigned_to IS NULL)`;
    case "mine": return ctx.userId ? sql`(cases.assigned_to = ${ctx.userId})` : sql`(false)`;
    case "breached": case "overdue": return SLA_BREACHED;
    case "at_risk": case "atrisk": return SLA_AT_RISK;
    case "linked": return sql`(cases.offense_id IS NOT NULL)`;
    case "pinned": return sql`(cases.priority_pinned = true)`;
    case "escalated": return sql`(cases.triage_score >= 75)`;
    default: return null;
  }
}

function hasTerm(value: string, tenantId: string): SQL | null {
  switch (value.toLowerCase()) {
    case "evidence": return sql`(COALESCE(cases.evidence_count, 0) > 0)`;
    case "comment": return sql`EXISTS (SELECT 1 FROM case_activities a WHERE a.case_id = cases.id AND a.content IS NOT NULL)`;
    case "attachment": return sql`EXISTS (SELECT 1 FROM case_attachments x WHERE x.case_id = cases.id)`;
    case "offense": return sql`(cases.offense_id IS NOT NULL)`;
    case "ticket": return sql`EXISTS (SELECT 1 FROM case_ticket_links l WHERE l.case_id = cases.id AND l.tenant_id = ${tenantId})`;
    case "sla": return sql`(cases.sla_deadline IS NOT NULL)`;
    case "disposition": return sql`(cases.disposition IS NOT NULL)`;
    case "notes": return sql`(cases.resolution_notes IS NOT NULL AND cases.resolution_notes <> '')`;
    case "tag": return sql`(jsonb_array_length(COALESCE(cases.tags, '[]'::jsonb)) > 0)`;
    case "assignee": return sql`(cases.assigned_to IS NOT NULL)`;
    default: return null;
  }
}

/**
 * A bare word searches the case AND everything hanging off it. This is the
 * whole point: what an analyst remembers is usually something somebody typed
 * into the timeline, not the title somebody generated.
 */
function freeText(value: string, tenantId: string): SQL {
  const needle = like(value);
  return sql`(
       cases.title ILIKE ${needle}
    OR cases.description ILIKE ${needle}
    OR cases.resolution_notes ILIKE ${needle}
    OR cases.category ILIKE ${needle}
    OR cases.id::text ILIKE ${like(value.replace(/^#/, ""))}
    OR ${TAG_MATCH(value)}
    OR ${childExists("case_activities", ["content"], value, tenantId)}
    OR ${childExists("case_evidence", ["title", "description", "content", "source"], value, tenantId)}
    OR ${childExists("case_attachments", ["original_name", "description"], value, tenantId)}
    OR ${childExists("case_info_requests", ["question", "answer", "subject", "recipient"], value, tenantId)}
    OR EXISTS (SELECT 1 FROM case_ticket_links l
                WHERE l.case_id = cases.id AND l.tenant_id = ${tenantId}
                  AND (l.external_key ILIKE ${needle} OR l.provider ILIKE ${needle}))
  )`;
}

/** One term → one predicate, or null when the value does not fit the field. */
function compileTerm(term: CaseTerm, ctx: CaseQueryContext): { sql: SQL; error?: string } | { sql: null; error: string } {
  const { field, op, value } = term;
  const t = ctx.tenantId;
  if (!field) return { sql: freeText(value, t) };

  const def = CASE_QUERY_FIELDS.find((f) => f.name === field) as CaseQueryField;
  const bad = (why: string) => ({ sql: null as null, error: `${field}: ${why}` });

  switch (field) {
    case "status": {
      const v = value.toLowerCase();
      if (!(CASE_STATUS_VALUES as readonly string[]).includes(v)) return bad(`"${value}" is not a status (${CASE_STATUS_VALUES.join(", ")})`);
      return { sql: sql`(cases.status = ${v})` };
    }
    case "priority": case "severity": {
      const s = orderedTerm(sql.raw(`cases.${field}`), op, value, CASE_SEVERITY_ORDER);
      return s ? { sql: s } : bad(`"${value}" is not one of ${CASE_SEVERITY_ORDER.join(", ")}`);
    }
    case "disposition": {
      const v = value.toLowerCase();
      if (/^(none|null)$/.test(v)) return { sql: sql`(cases.disposition IS NULL)` };
      if (!(CASE_DISPOSITION_VALUES as readonly string[]).includes(v)) return bad(`"${value}" is not a disposition (${CASE_DISPOSITION_VALUES.join(", ")})`);
      return { sql: sql`(cases.disposition = ${v})` };
    }
    case "category": return { sql: sql`(cases.category ILIKE ${like(value)})` };
    case "assignee": return { sql: userTerm(sql`cases.assigned_to`, value, ctx) };
    case "creator": return { sql: userTerm(sql`cases.created_by`, value, ctx) };
    case "closedby": return { sql: userTerm(sql`cases.closed_by`, value, ctx) };
    case "tag": return { sql: TAG_MATCH(value) };
    case "offense":
      return /^(none|null)$/i.test(value)
        ? { sql: sql`(cases.offense_id IS NULL)` }
        : { sql: sql`(cases.offense_id::text ILIKE ${like(value)})` };
    case "score": case "evidence": case "activity": {
      const col = field === "score" ? sql`cases.triage_score`
        : field === "evidence" ? sql`COALESCE(cases.evidence_count, 0)`
        : sql`COALESCE(cases.activity_count, 0)`;
      const s = numberTerm(col, op, value);
      return s ? { sql: s } : bad(`"${value}" is not a number`);
    }
    case "created": case "updated": case "closed": case "due": {
      const col = field === "created" ? sql`cases.created_at`
        : field === "updated" ? sql`cases.updated_at`
        : field === "closed" ? sql`cases.closed_at`
        : sql`cases.sla_deadline`;
      const s = dateTerm(col, op, value);
      return s ? { sql: s } : bad(`"${value}" is not a date or an age like 7d, 24h, 2w`);
    }
    case "id": return { sql: sql`(cases.id::text ILIKE ${like(value.replace(/^#/, ""))})` };
    case "title": return { sql: sql`(cases.title ILIKE ${like(value)})` };
    case "description": return { sql: sql`(cases.description ILIKE ${like(value)})` };
    case "notes": return { sql: sql`(cases.resolution_notes ILIKE ${like(value)})` };
    case "comment": return { sql: childExists("case_activities", ["content"], value, t) };
    case "evidencetext": return { sql: childExists("case_evidence", ["title", "description", "content", "source"], value, t) };
    case "file": return { sql: childExists("case_attachments", ["original_name", "description"], value, t) };
    case "question": return { sql: childExists("case_info_requests", ["question", "subject"], value, t) };
    case "answer": return { sql: childExists("case_info_requests", ["answer"], value, t) };
    case "ticket": return { sql: sql`EXISTS (SELECT 1 FROM case_ticket_links l WHERE l.case_id = cases.id AND l.tenant_id = ${t} AND (l.external_key ILIKE ${like(value)} OR l.provider ILIKE ${like(value)} OR l.external_id ILIKE ${like(value)}))` };
    case "is": {
      const s = isTerm(value, ctx);
      return s ? { sql: s } : bad(`"${value}" is not one of ${CASE_IS_VALUES.join(", ")}`);
    }
    case "has": {
      const s = hasTerm(value, t);
      return s ? { sql: s } : bad(`"${value}" is not one of ${CASE_HAS_VALUES.join(", ")}`);
    }
    default:
      return bad(`"${def?.name ?? field}" is catalogued but not compiled — this is a bug, not your query`);
  }
}

export interface CompiledCaseQuery {
  /** The predicate, or null when the query contributes no filter. */
  where: SQL | null;
  /** Everything wrong with the query, in the order it was written. */
  errors: string[];
  /** Bare text terms, so the UI can highlight them in the results. */
  text: string[];
  /** How many terms actually compiled. */
  termCount: number;
}

/**
 * Compile a query string. The caller AND-s `where` onto its own tenant filter —
 * this never emits one, so it cannot be the thing that forgets it.
 */
export function buildCaseQuery(input: string, ctx: CaseQueryContext): CompiledCaseQuery {
  const parsed = parseCaseQuery(input);
  const errors = [...parsed.errors];
  const groupSql: SQL[] = [];
  let termCount = 0;

  for (const group of parsed.groups) {
    const parts: SQL[] = [];
    for (const term of group) {
      const r = compileTerm(term, ctx);
      if (r.sql === null) { errors.push(r.error); continue; }
      parts.push(term.negated ? sql`(NOT ${r.sql})` : r.sql);
      termCount++;
    }
    if (parts.length === 1) groupSql.push(parts[0]);
    else if (parts.length > 1) groupSql.push(sql`(${sql.join(parts, sql` OR `)})`);
  }

  return {
    where: groupSql.length === 0 ? null : sql.join(groupSql, sql` AND `),
    errors,
    text: parsed.text,
    termCount,
  };
}
