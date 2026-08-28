// ── Offense investigation evidence (V74-AI-001) ──────────────────────────────
//
// What an AI investigation of an offense is allowed to look at.
//
// The investigate route used to build its prompt from `securityLogs WHERE
// tenantId = ? AND timestamp >= now() - 24h ORDER BY timestamp DESC LIMIT 20`
// and label the result "RELATED LOG EVENTS". Nothing in that query mentions the
// offense. It is the tenant's most recent traffic, which is "related" to the
// offense only by coincidence — and on an offense whose evidence is older than
// a day, it returns rows belonging to something else entirely, or nothing.
//
// The v74 external validation caught the consequence: a high-severity
// "Brute Force — 5 Failed Logins in 5 Minutes" offense carrying logCount 8 was
// investigated, the 24-hour window missed all eight linked events, and the
// model — additionally told "Alert Count: 1", because the route labelled
// `iocCount` (one IP) as the alert count — reported that only a single failed
// attempt existed and leaned toward false positive. Every number the analyst
// read was wrong, and the platform held the correct ones the whole time.
//
// Evidence is therefore selected in a fixed order of decreasing certainty, and
// which one was used is always reported rather than inferred:
//
//   linked          — rows joined through log_offense_mapping, the relation the
//                     correlation engine writes (server/offenseEvidence.ts) and
//                     the same relation offense.log_count is derived from. This
//                     is the ground truth and has no time window at all.
//   entity_fallback — no mapping rows (a hand-created offense, or evidence aged
//                     out): a deterministic query over the offense's OWN
//                     artifacts (IPs, users, hosts) bounded by the offense's own
//                     first_seen…last_updated, widened by a margin. Never the
//                     wall clock.
//   insufficient    — neither produced anything. Said plainly, so the model is
//                     asked to reason about an absence instead of inventing a
//                     presence.
//
// The caller gets the aggregate as well as the sample, so the prompt can state
// "8 linked events; 8 included" instead of implying the sample is the whole.

import { db } from "./db";
import { and, eq, gte, lte, desc, inArray, or, sql } from "drizzle-orm";
import { securityLogs, offenseArtifacts } from "@shared/schema";
import { storage } from "./storage";

export type EvidenceMode = "linked" | "entity_fallback" | "insufficient";

export interface EvidenceRow {
  timestamp: Date | null;
  level: string | null;
  category: string | null;
  source: string | null;
  sourceIp: string | null;
  user: string | null;
  message: string | null;
}

export interface InvestigationEvidence {
  evidenceMode: EvidenceMode;
  /** Events the platform holds for THIS offense. Never a tenant-wide count. */
  eventCount: number;
  /** Indicators of compromise on the offense. A different quantity from eventCount. */
  iocCount: number;
  /** How many of `eventCount` are actually in the prompt. */
  sampledEventCount: number;
  /** The span the evidence was drawn from, or null when it was not time-bounded. */
  evidenceWindow: { start: string; end: string } | null;
  /** Human-readable description of HOW the rows were selected. Goes in the prompt. */
  selector: string;
  rows: EvidenceRow[];
}

/** How many evidence rows may reach the prompt. The aggregate always reports the true total. */
export const EVIDENCE_SAMPLE_CAP = 40;

/**
 * Margin added on each side of the offense's own first_seen…last_updated span in
 * entity-fallback mode. An offense's window is recorded when it is created and
 * updated; the source events that justify it can sit slightly outside it
 * (ingestion lag, a correlation window that opened before first_seen). This is a
 * bounded widening of the OFFENSE's window — it is not a wall-clock window, and
 * it does not grow with how long ago the offense happened.
 */
export const ENTITY_FALLBACK_MARGIN_MS = 60 * 60 * 1000;

interface OffenseLike {
  id: string;
  tenantId: string | null;
  iocCount?: number | null;
  logCount?: number | null;
  firstSeen?: Date | null;
  lastUpdated?: Date | null;
  createdAt?: Date | null;
}

function toRow(l: any): EvidenceRow {
  return {
    timestamp: toDate(l.timestamp),
    level: l.level ?? l.severity ?? null,
    category: l.category ?? null,
    source: l.source ?? null,
    sourceIp: l.sourceIp ?? null,
    user: l.user ?? null,
    message: l.message ?? null,
  };
}

/**
 * Timestamps arrive as Date from a typed drizzle select, but as a string from a
 * raw query or anything that has been through JSON. Coercing here means the
 * fallback window is computed from whichever shape the caller happens to hold,
 * rather than throwing on the one that is easy to miss in review.
 */
function toDate(v: unknown): Date | null {
  if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v;
  if (typeof v === "string" || typeof v === "number") {
    const d = new Date(v);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  return null;
}

function spanOf(rows: EvidenceRow[]): { start: string; end: string } | null {
  const times = rows.map((r) => toDate(r.timestamp)).filter((t): t is Date => !!t).map((t) => t.getTime());
  if (times.length === 0) return null;
  return { start: new Date(Math.min(...times)).toISOString(), end: new Date(Math.max(...times)).toISOString() };
}

/**
 * Load the evidence an investigation of `off` is entitled to reason about.
 *
 * Never queries by wall clock, and never returns a row that is not tied to this
 * offense by a mapping row or by one of the offense's own artifacts.
 */
export async function getOffenseInvestigationEvidence(off: OffenseLike): Promise<InvestigationEvidence> {
  const iocCount = Number(off.iocCount ?? 0);

  // ── 1. Linked evidence: the relation the correlation engine actually writes.
  // storage.getLogsByOffense carries the authoritative cross-tenant guard (it
  // joins securityLogs on the OFFENSE's tenant), so a mapping row pointing at
  // another tenant's log can never surface here. Reusing it means that guard has
  // exactly one implementation.
  const linked = await storage.getLogsByOffense(off.id, { limit: EVIDENCE_SAMPLE_CAP });
  if (linked.length > 0) {
    const total = await storage.getLogsByOffenseCount(off.id);
    const rows = linked.map(toRow);
    return {
      evidenceMode: "linked",
      // The mapping-derived count is authoritative; log_count is a denormalised
      // mirror of it and can lag. Prefer the count, fall back to the column.
      eventCount: total > 0 ? total : Number(off.logCount ?? rows.length),
      iocCount,
      sampledEventCount: rows.length,
      evidenceWindow: spanOf(rows),
      selector: `log_offense_mapping WHERE offense_id = ${off.id}`,
      rows,
    };
  }

  // ── 2. Entity fallback: the offense's OWN artifacts, over the OFFENSE's own
  // window. Deliberate and disclosed, never a tenant-wide sample.
  if (off.tenantId) {
    const artifacts = await db
      .select({ artifactType: offenseArtifacts.artifactType, value: offenseArtifacts.value })
      .from(offenseArtifacts)
      .where(and(eq(offenseArtifacts.offenseId, off.id), eq(offenseArtifacts.tenantId, off.tenantId)))
      .limit(50);

    type Artifact = { artifactType: string | null; value: string | null };
    const valuesOf = (types: string[]): string[] => [
      ...new Set(
        (artifacts as Artifact[])
          .filter((a) => a.artifactType != null && types.includes(a.artifactType))
          .map((a) => a.value)
          .filter((v): v is string => typeof v === "string" && v.length > 0),
      ),
    ];
    const ips = valuesOf(["ip_address"]);
    const users = valuesOf(["user_account", "email"]);

    if (ips.length > 0 || users.length > 0) {
      const anchorStart = toDate(off.firstSeen) ?? toDate(off.createdAt);
      const anchorEnd = toDate(off.lastUpdated) ?? toDate(off.createdAt);
      const predicates: any[] = [eq(securityLogs.tenantId, off.tenantId)];
      if (anchorStart) predicates.push(gte(securityLogs.timestamp, new Date(anchorStart.getTime() - ENTITY_FALLBACK_MARGIN_MS)));
      if (anchorEnd) predicates.push(lte(securityLogs.timestamp, new Date(anchorEnd.getTime() + ENTITY_FALLBACK_MARGIN_MS)));

      const entityMatch: any[] = [];
      if (ips.length > 0) {
        entityMatch.push(inArray(securityLogs.sourceIp, ips));
        entityMatch.push(inArray(securityLogs.destinationIp, ips));
      }
      if (users.length > 0) entityMatch.push(inArray(securityLogs.user, users));
      predicates.push(entityMatch.length === 1 ? entityMatch[0] : or(...entityMatch));

      const where = and(...predicates);
      const rowsRaw = await db
        .select({
          timestamp: securityLogs.timestamp, level: securityLogs.level, category: securityLogs.category,
          source: securityLogs.source, sourceIp: securityLogs.sourceIp, user: securityLogs.user, message: securityLogs.message,
        })
        .from(securityLogs)
        .where(where)
        .orderBy(desc(securityLogs.timestamp))
        .limit(EVIDENCE_SAMPLE_CAP);

      if (rowsRaw.length > 0) {
        const [{ n }] = await db.select({ n: sql<number>`count(*)::int` }).from(securityLogs).where(where) as any;
        const rows = rowsRaw.map(toRow);
        const facets = [ips.length ? `ip in (${ips.slice(0, 5).join(", ")})` : "", users.length ? `user in (${users.slice(0, 5).join(", ")})` : ""].filter(Boolean).join(" or ");
        return {
          evidenceMode: "entity_fallback",
          eventCount: Number(n ?? rows.length),
          iocCount,
          sampledEventCount: rows.length,
          evidenceWindow: anchorStart && anchorEnd
            ? {
                start: new Date(anchorStart.getTime() - ENTITY_FALLBACK_MARGIN_MS).toISOString(),
                end: new Date(anchorEnd.getTime() + ENTITY_FALLBACK_MARGIN_MS).toISOString(),
              }
            : spanOf(rows),
          selector: `offense artifacts (${facets}) within the offense's own first_seen…last_updated ±60m`,
          rows,
        };
      }
    }
  }

  // ── 3. Nothing. Say so; do not substitute unrelated traffic.
  return {
    evidenceMode: "insufficient",
    eventCount: 0,
    iocCount,
    sampledEventCount: 0,
    evidenceWindow: null,
    selector: "no linked events and no artifact-matched events for this offense",
    rows: [],
  };
}

/**
 * Catch a narrative that contradicts the evidence it was given.
 *
 * This is the guard the v74 finding asks for, and it is deliberately narrow: it
 * only fires on an EXPLICIT small-count claim about events/attempts when the
 * platform holds materially more. It never edits the narrative — an analyst is
 * shown the model's words plus the contradiction, because silently rewriting a
 * model's output is its own kind of dishonesty.
 */
export function detectEvidenceContradictions(narrative: string, eventCount: number): string[] {
  if (!narrative || eventCount <= 1) return [];
  const out: string[] = [];
  const NOUN = "(?:failed\\s+)?(?:login\\s+)?(?:attempt|event|log|entry|record|occurrence|failure|hit)s?";
  const WORD_NUM: Record<string, number> = { one: 1, a: 1, an: 1, single: 1, two: 2, three: 3, four: 4, five: 5 };

  const patterns = [
    new RegExp(`\\bonly\\s+(one|a|an|single|two|three|four|five|\\d+)\\s+${NOUN}\\b`, "gi"),
    new RegExp(`\\b(?:just|merely)\\s+(one|a|an|single|two|three|four|five|\\d+)\\s+${NOUN}\\b`, "gi"),
    new RegExp(`\\ba\\s+single\\s+${NOUN}\\b`, "gi"),
    new RegExp(`\\b(one|two|three|four|five|\\d+)\\s+${NOUN}\\s+(?:is|are|was|were)\\s+(?:present|recorded|observed|found)\\b`, "gi"),
  ];

  for (const re of patterns) {
    for (const m of narrative.matchAll(re)) {
      const raw = (m[1] ?? "single").toLowerCase();
      const claimed = WORD_NUM[raw] ?? Number(raw);
      if (!Number.isFinite(claimed) || claimed >= eventCount) continue;
      out.push(
        `The report states "${m[0].trim()}", but this offense has ${eventCount} events in its evidence set. ` +
        `Treat the narrative's counts as unreliable and read the evidence scope shown above it.`,
      );
    }
  }
  return [...new Set(out)];
}
