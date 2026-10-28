/**
 * Tune from the thing in front of you, and see what it would cost first.
 *
 * WHY. Suppression works — server/suppressionEngine.ts is consulted before an
 * alert is created, so a suppressed pattern never becomes an alert, never
 * becomes an offense and never becomes a case. But the only way to reach it was
 * to leave the investigation, open the Suppression Rules page, and retype a
 * field, an operator and a value from memory. That is the slowest and the most
 * error-prone path available, and it is why tuning goes undone: the analyst who
 * KNOWS this is noise is the one who never has a spare five minutes.
 *
 * So tuning starts from the object: a case, or the offense under it. The
 * candidate rules are built from that object's own field values, not typed.
 *
 * AND EVERY CANDIDATE STATES ITS BLAST RADIUS BEFORE IT IS CREATED.
 *
 * This is the part that is usually missing, and it is the part that makes
 * tuning safe enough to actually do. A suppression rule is a decision to stop
 * seeing something, taken in thirty seconds, by someone looking at one event.
 * Each candidate here is measured against real history first:
 *
 *   · how many events it would have matched in the window, and the window;
 *   · how many OPEN cases would never have existed — the number that matters,
 *     because a rule that silences 4,000 events and one live intrusion is not
 *     a tuning, it is an outage you asked for.
 *
 * FOUR RULES IT HOLDS TO.
 *
 * 1. A CANDIDATE MUST MATCH THE THING YOU ARE TUNING FROM. Every proposal is
 *    re-run through the real matcher against the originating event, and one
 *    that does not match is not offered. A tuning rule that would not have
 *    stopped the alert you are looking at is wrong, however plausible it reads.
 * 2. A COUNT IS ALWAYS QUALIFIED BY ITS WINDOW. "412 events" means nothing;
 *    "412 in the last 7 days" is a decision. `sampleWindowDays` travels with
 *    every number and the UI prints it.
 * 3. MATCHING NOTHING IS A WARNING, NOT A REASSURANCE. A candidate with a zero
 *    count is surfaced with that said plainly — it usually means the field is
 *    empty on these events, so the rule is inert rather than safe.
 * 4. THIS MODULE PROPOSES; IT NEVER CREATES. Writing a rule stays on the
 *    existing authenticated, role-gated route, so the audit trail has one
 *    shape and one place.
 *
 * #StumpIndustriesLLC;)
 */
import { sql } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";
import {
  shouldSuppress, buildSuppressionAlert, isSuppressionField,
  type SuppressionCondition, type SuppressionRule,
} from "./suppressionEngine";

const log = createChildLogger("tuning");

/** Thrown when the subject cannot yield an event, carrying the reason verbatim. */
class NoSubject extends Error {}

/** How far back a blast radius is measured. Named in every result. */
export const SAMPLE_WINDOW_DAYS = 7;
/** Events scanned per candidate. A blast radius is an estimate, not a census. */
export const SAMPLE_SCAN_CAP = 200_000;
/** Candidates offered. More than this is a menu nobody reads. */
export const MAX_PROPOSALS = 6;

export type TuningSubject =
  | { kind: "case"; id: string }
  | { kind: "offense"; id: string }
  | { kind: "log"; id: string };

/** The event a proposal is derived from, projected onto the matcher's shape. */
export interface TuningEvent {
  logId: string | null;
  fields: Record<string, any>;
  /** Where the event came from, for the dialog's header. */
  via: string;
}

export interface TuningProposal {
  /** Stable key, so the UI can list without inventing ids. */
  key: string;
  title: string;
  /** Why an analyst would pick this one over the others. */
  rationale: string;
  conditions: SuppressionCondition[];
  /** Events in the window this would have matched. */
  matchedEvents: number;
  /** True when the scan hit its cap — the count is a floor, not a total. */
  capped: boolean;
  /** OPEN cases whose offense rests on a matched event. The number that matters. */
  affectedOpenCases: number;
  /** Titles of a few of them, so the cost is legible rather than numeric. */
  affectedCaseTitles: string[];
  /** narrow | broad | inert — derived, never asserted by hand. */
  risk: "narrow" | "broad" | "inert";
  /** The caveat this proposal must carry when shown. */
  caveat: string | null;
}

export interface TuningProposalSet {
  subject: TuningSubject;
  event: TuningEvent | null;
  sampleWindowDays: number;
  proposals: TuningProposal[];
  /** Why there is nothing to offer, when there is nothing to offer. */
  unavailable: string | null;
}

// ── resolving the subject to one representative event ────────────────────────

const EVENT_COLUMNS = sql`
  l.id, l.message, l.source_ip, l.destination_ip, l.category, l.source,
  l.level, l."user", l.port, l.protocol, l.action, l.threat_score, l.timestamp
`;

/** snake → the camelCase keys buildSuppressionAlert projects onto. */
function toAlertShape(row: any): Record<string, any> {
  return buildSuppressionAlert({
    message: row.message,
    sourceIp: row.source_ip,
    destinationIp: row.destination_ip,
    category: row.category,
    source: row.source,
    level: row.level,
    user: row.user,
    port: row.port,
    protocol: row.protocol,
    action: row.action,
    threatScore: row.threat_score,
  });
}

/**
 * The event a tuning decision should be made from.
 *
 * For an offense that is its PRIMARY log — the one the correlation fired on —
 * falling back to any mapped log. For a case it is the linked offense's, which
 * is the only honest answer: a case with no offense has no event behind it, and
 * inventing one from the case's title would produce a rule matching nothing.
 */
export async function resolveTuningEvent(tenantId: string, subject: TuningSubject): Promise<TuningEvent | null> {
  try {
    if (subject.kind === "log") {
      const r = await db.execute(sql`SELECT ${EVENT_COLUMNS} FROM security_logs l WHERE l.id = ${subject.id} AND l.tenant_id = ${tenantId} LIMIT 1`);
      const row = r.rows[0] as any;
      return row ? { logId: String(row.id), fields: toAlertShape(row), via: "this event" } : null;
    }

    let offenseId = subject.id;
    if (subject.kind === "case") {
      const c = await db.execute(sql`SELECT offense_id FROM cases WHERE id = ${subject.id} AND tenant_id = ${tenantId} LIMIT 1`);
      const row = c.rows[0] as any;
      if (!row) throw new NoSubject("That case does not exist in this tenant.");
      if (!row.offense_id) throw new NoSubject("This case has no linked offense, so there is no event behind it to tune on. Link an offense first — a rule built from a case's title would match nothing.");
      offenseId = String(row.offense_id);
    }

    const r = await db.execute(sql`
      SELECT ${EVENT_COLUMNS}
        FROM log_offense_mapping m
        JOIN security_logs l ON l.id = m.log_id
       WHERE m.offense_id = ${offenseId} AND l.tenant_id = ${tenantId}
       ORDER BY (m.relevance = 'primary') DESC, m.confidence DESC NULLS LAST, l.timestamp DESC
       LIMIT 1`);
    const row = r.rows[0] as any;
    if (!row) return null;
    return {
      logId: String(row.id),
      fields: toAlertShape(row),
      via: subject.kind === "case" ? "the event under this case's offense" : "this offense's primary event",
    };
  } catch (err: any) {
    if (err instanceof NoSubject) throw err;
    log.warn(`resolveTuningEvent failed: ${err?.message ?? String(err)}`);
    return null;
  }
}

// ── candidate construction ───────────────────────────────────────────────────

const usable = (v: unknown): string | null => {
  if (v === null || v === undefined) return null;
  if (typeof v === "number") return Number.isFinite(v) ? String(v) : null;
  if (typeof v !== "string") return null;
  const t = v.trim();
  return t.length === 0 || t.length > 200 ? null : t;
};

/**
 * A stable phrase from a message: the leading words, with anything that looks
 * like a value (a number, an address, a hex blob, a quoted token) dropped. A
 * suppression rule keyed on "Failed password for svc_backup from 192.0.2.45"
 * matches exactly one login and is useless; keyed on "Failed password for" it
 * matches the pattern, which is what tuning means.
 */
export function messageSkeleton(message: string): string | null {
  const words = message
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, " ")
    .replace(/\b[a-fA-F0-9]{8,}\b/g, " ")
    .replace(/\b\d+\b/g, " ")
    .replace(/["'`].*?["'`]/g, " ")
    .split(/[\s:;,|=\[\]()]+/)
    .filter((w) => /^[A-Za-z][A-Za-z._/-]{1,}$/.test(w));
  if (words.length < 2) return null;
  const phrase = words.slice(0, 4).join(" ");
  return phrase.length >= 8 ? phrase : null;
}

function candidates(f: Record<string, any>): Array<{ key: string; title: string; rationale: string; conditions: SuppressionCondition[] }> {
  const out: Array<{ key: string; title: string; rationale: string; conditions: SuppressionCondition[] }> = [];
  const eq = (field: string, value: string): SuppressionCondition => ({ field, operator: "equals", value });
  const has = (k: string) => usable(f[k]);

  const src = has("sourceIp"), user = has("user"), action = has("action");
  const category = has("category"), source = has("source"), dst = has("destinationIp");
  const message = typeof f.message === "string" ? f.message : "";
  const skeleton = messageSkeleton(message);

  if (src && action) out.push({
    key: "src+action", title: `${action} from ${src}`,
    rationale: "The narrowest useful rule: this behaviour, from this one address.",
    conditions: [eq("sourceIp", src), eq("action", action)],
  });
  if (user && action) out.push({
    key: "user+action", title: `${action} by ${user}`,
    rationale: "This account doing this thing — right when a service account is the noise.",
    conditions: [eq("user", user), eq("action", action)],
  });
  if (src && skeleton) out.push({
    key: "src+message", title: `“${skeleton}…” from ${src}`,
    rationale: "The message pattern rather than the exact line, still pinned to one source.",
    conditions: [eq("sourceIp", src), { field: "message", operator: "contains", value: skeleton }],
  });
  if (src && dst) out.push({
    key: "src+dst", title: `${src} → ${dst}`,
    rationale: "One conversation. Useful for a scanner or a backup job talking to one host.",
    conditions: [eq("sourceIp", src), eq("destinationIp", dst)],
  });
  if (src) out.push({
    key: "src", title: `Everything from ${src}`,
    rationale: "Broad. Everything this address does stops alerting, not just this behaviour.",
    conditions: [eq("sourceIp", src)],
  });
  if (category && source) out.push({
    key: "category+source", title: `${category} from ${source}`,
    rationale: "Broadest offered. A whole category from a whole log source goes quiet.",
    conditions: [eq("category", category), eq("source", source)],
  });
  return out.filter((c) => c.conditions.every((x) => isSuppressionField(x.field)));
}

// ── blast radius ─────────────────────────────────────────────────────────────

/** One condition → a SQL predicate over security_logs. Values are bound. */
function conditionSql(c: SuppressionCondition): ReturnType<typeof sql> | null {
  const col = {
    message: sql`l.message`, sourceIp: sql`l.source_ip`, destinationIp: sql`l.destination_ip`,
    category: sql`l.category`, source: sql`l.source`, level: sql`l.level`,
    user: sql`l."user"`, port: sql`l.port::text`, protocol: sql`l.protocol`,
    action: sql`l.action`, threatScore: sql`l.threat_score::text`,
  }[c.field];
  if (!col) return null;
  if (c.operator === "equals") return sql`(${col} = ${c.value})`;
  if (c.operator === "contains") return sql`(${col} ILIKE ${"%" + c.value.replace(/[\\%_]/g, (m) => "\\" + m) + "%"})`;
  return null;   // only the two the proposals use — anything else is not measured
}

interface Radius { matchedEvents: number; capped: boolean; affectedOpenCases: number; affectedCaseTitles: string[] }

/**
 * `excludeCaseId` is the case being tuned FROM. It is always hit — that is what
 * tuning means — so counting it makes every proposal read "1 open case
 * affected" and the number stops carrying information. What an analyst needs is
 * the OTHER live work this would have erased.
 */
async function measure(tenantId: string, conditions: SuppressionCondition[], excludeCaseId?: string): Promise<Radius | null> {
  const preds = conditions.map(conditionSql);
  if (preds.some((p) => p === null)) return null;
  const where = sql.join(preds as any[], sql` AND `);
  const since = new Date(Date.now() - SAMPLE_WINDOW_DAYS * 86_400_000);

  const counted = await db.execute(sql`
    SELECT count(*)::int AS n FROM (
      SELECT 1 FROM security_logs l
       WHERE l.tenant_id = ${tenantId} AND l.timestamp >= ${since} AND (${where})
       LIMIT ${SAMPLE_SCAN_CAP}
    ) s`);
  const matchedEvents = Number((counted.rows[0] as any)?.n ?? 0);

  // The cost that is not a number of log lines: live work that would not exist.
  const cases = await db.execute(sql`
    SELECT c.title FROM cases c
     WHERE c.tenant_id = ${tenantId}
       AND c.status NOT IN ('resolved', 'closed')
       AND c.offense_id IS NOT NULL
       AND (${excludeCaseId ?? ""} = '' OR c.id <> ${excludeCaseId ?? ""})
       AND EXISTS (
         SELECT 1 FROM log_offense_mapping m
           JOIN security_logs l ON l.id = m.log_id
          WHERE m.offense_id = c.offense_id AND l.tenant_id = ${tenantId} AND (${where})
       )
     ORDER BY c.triage_score DESC
     LIMIT 25`);
  const titles = (cases.rows as any[]).map((r) => String(r.title));

  return {
    matchedEvents,
    capped: matchedEvents >= SAMPLE_SCAN_CAP,
    affectedOpenCases: titles.length,
    affectedCaseTitles: titles.slice(0, 3),
  };
}

// ── the public call ──────────────────────────────────────────────────────────

/** A proposal's own rule object, for re-running it through the real matcher. */
function asRule(conditions: SuppressionCondition[], tenantId: string): SuppressionRule {
  return {
    id: "proposal", name: "proposal", description: "", tenantId, conditions,
    suppressDurationMinutes: 0, reason: "", createdBy: "", hitCount: 0,
    isActive: true, createdAt: new Date(), appliesToChildren: false, childMayDisable: false,
  };
}

export async function proposeTuning(tenantId: string, subject: TuningSubject): Promise<TuningProposalSet> {
  const base: TuningProposalSet = {
    subject, event: null, sampleWindowDays: SAMPLE_WINDOW_DAYS, proposals: [], unavailable: null,
  };

  let event: TuningEvent | null;
  try {
    event = await resolveTuningEvent(tenantId, subject);
  } catch (err: any) {
    return { ...base, unavailable: err instanceof NoSubject ? err.message : "Could not read the event behind this." };
  }
  if (!event) {
    return { ...base, unavailable: "No event is mapped to this, so there is nothing to build a rule from." };
  }

  const out: TuningProposal[] = [];
  for (const cand of candidates(event.fields).slice(0, MAX_PROPOSALS)) {
    // Rule 1: it must stop the thing you are tuning from. Re-run through the
    // REAL matcher, not a re-implementation of it.
    const { suppressed } = shouldSuppress(event.fields, [asRule(cand.conditions, tenantId)]);
    if (!suppressed) continue;

    const radius = await measure(tenantId, cand.conditions, subject.kind === "case" ? subject.id : undefined);
    if (!radius) continue;

    const risk: TuningProposal["risk"] =
      radius.matchedEvents === 0 ? "inert"
      : (radius.affectedOpenCases > 0 || radius.capped || radius.matchedEvents > 5_000) ? "broad"
      : "narrow";

    const caveat =
      risk === "inert"
        ? `Matched nothing in the last ${SAMPLE_WINDOW_DAYS} days. That usually means one of these fields is empty on these events — the rule would be inert, not safe.`
      : radius.affectedOpenCases > 0
        ? `${radius.affectedOpenCases} OTHER open case${radius.affectedOpenCases === 1 ? "" : "s"} rest${radius.affectedOpenCases === 1 ? "s" : ""} on events this would have silenced${radius.affectedCaseTitles.length ? ` — ${radius.affectedCaseTitles.join("; ")}` : ""}.`
      : radius.capped
        ? `Stopped counting at ${SAMPLE_SCAN_CAP.toLocaleString()} — the real number is higher.`
        : null;

    out.push({ ...cand, ...radius, risk, caveat });
  }

  return {
    ...base,
    event,
    proposals: out,
    unavailable: out.length === 0
      ? "Nothing could be proposed from this event — its fields are empty where a rule would have to match."
      : null,
  };
}
