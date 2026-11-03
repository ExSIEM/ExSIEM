/**
 * Executes a validated natural-language search intent with facet provenance
 * and zero-result diagnosis (V73-AI-001).
 *
 * The v73 external validation reproduced an investigation blind spot in
 * /api/siem/ai-log-search: for "Show failed SSH login attempts from
 * 198.51.100.44 in the last 24 hours" the model emitted a correct sourceIp
 * and freeText — and also *inferred* source="sshd" and
 * category="authentication". The webhook ingest path stores the transport
 * category "ingested", so the inferred category predicate ANDed every real
 * matching row out of the result, and the route returned an unqualified
 * HTTP 200 total:0 while deterministic controls (ip:198.51.100.44, and the
 * same plus "Failed password") returned the evidence. An analyst reading
 * that answer stops hunting.
 *
 * The contract here, per the audit's remediation:
 *  - GROUNDED facets — values present in the analyst's own words (exact IPs,
 *    the time window, message keywords, the level enum, a username) — stay
 *    exact and are never loosened.
 *  - INFERRED facets — `source` and `category`, semantic labels the model
 *    guesses — are applied to the direct query unchanged, but when the direct
 *    query returns zero rows they are removed one at a time (category first,
 *    then source: category is the label most often invented) and the query
 *    re-run. Rows found by a relaxed query are returned as an explicitly
 *    MARKED fallback (`queryRewrite` + `fallbackRows` + a warning naming the
 *    removed field), never silently presented as the direct result.
 *  - A zero that survives relaxation is returned as a *reviewed* empty
 *    result, saying the safety checks ran — distinguishable from a raw
 *    model-shaped zero.
 *
 * Explicit analyst token searches (ip:… category:…) never reach this module;
 * their exactness is part of the structured mode's contract.
 */
import { and, desc, eq, ilike, sql } from "drizzle-orm";
import { escapeLike } from "./storage";
import { db } from "./db";
import { securityLogs } from "@shared/schema";
import type { NlSearchIntent } from "./lib/nlSearchIntent";
import { createChildLogger } from "./logger";

const nlLog = createChildLogger("nl-search");

export interface NlSearchOutcome {
  /** Rows of the DIRECT (un-relaxed) query — empty when it matched nothing. */
  rows: any[];
  /** Count of the direct query. Mirrored as directResultCount in responses. */
  total: number;
  /** Set when a relaxed re-run found rows the direct query missed. */
  queryRewrite: { relaxedFields: string[]; fallbackCount: number; note: string } | null;
  /** Rows of the successful relaxed query (bounded by maxResults). */
  fallbackRows: any[];
  /** Human-readable qualifications: fallback served, or reviewed-empty. */
  warnings: string[];
}

export async function executeNlIntentSearch(
  tenantId: string,
  it: NlSearchIntent,
  maxResults: number,
  /** Q23: the analyst's explicit window — authoritative over the model's `lastHours`. */
  window?: { start?: Date; end?: Date },
): Promise<NlSearchOutcome> {
  const grounded: any[] = [eq(securityLogs.tenantId, tenantId)];
  if (window?.start) grounded.push(sql`${securityLogs.timestamp} >= ${window.start.toISOString()}`);
  if (window?.end) grounded.push(sql`${securityLogs.timestamp} <= ${window.end.toISOString()}`);
  if (it.sourceIp) grounded.push(eq(securityLogs.sourceIp, it.sourceIp));
  if (it.destinationIp) grounded.push(eq(securityLogs.destinationIp, it.destinationIp));
  if (it.level) grounded.push(eq(securityLogs.level, it.level));
  if (it.user) grounded.push(ilike(securityLogs.user, `%${escapeLike(String(it.user))}%`));
  if (it.lastHours && !window?.start && !window?.end) grounded.push(sql`${securityLogs.timestamp} >= NOW() - (${it.lastHours} * INTERVAL '1 hour')`);
  if (it.freeText) {
    const term = "%" + escapeLike(String(it.freeText)) + "%";
    grounded.push(sql`(${securityLogs.message} ILIKE ${term} OR ${securityLogs.source} ILIKE ${term} OR ${securityLogs.category} ILIKE ${term})`);
  }

  const inferred: Array<{ field: "category" | "source"; cond: any }> = [];
  if (it.source) inferred.push({ field: "source", cond: ilike(securityLogs.source, `%${escapeLike(String(it.source))}%`) });
  if (it.category) inferred.push({ field: "category", cond: ilike(securityLogs.category, `%${escapeLike(String(it.category))}%`) });

  const run = async (conds: any[], withRows: boolean) => {
    const where = conds.length > 1 ? and(...conds) : conds[0];
    const [c] = await db.select({ count: sql<number>`count(*)::int` }).from(securityLogs).where(where);
    const count = c?.count ?? 0;
    const rows = withRows && count > 0
      ? await db.select().from(securityLogs).where(where).orderBy(desc(securityLogs.timestamp)).limit(maxResults)
      : [];
    return { count, rows };
  };

  const direct = await run([...grounded, ...inferred.map((f) => f.cond)], true);
  const outcome: NlSearchOutcome = {
    rows: direct.rows,
    total: direct.count,
    queryRewrite: null,
    fallbackRows: [],
    warnings: [],
  };
  if (direct.count > 0 || inferred.length === 0) return outcome;

  // Zero-result diagnosis: bounded (at most one re-run per inferred facet),
  // parameterized (same builders as the direct query), grounded facets pinned.
  const removed: string[] = [];
  let remaining = [...inferred];
  for (const field of ["category", "source"] as const) {
    if (!remaining.some((f) => f.field === field)) continue;
    remaining = remaining.filter((f) => f.field !== field);
    removed.push(field);
    const relaxed = await run([...grounded, ...remaining.map((f) => f.cond)], true);
    if (relaxed.count > 0) {
      const note =
        `No direct matches for the interpreted query; matching evidence was found after removing the ` +
        `AI-inferred ${removed.join(" and ")} filter${removed.length > 1 ? "s" : ""}.`;
      outcome.queryRewrite = { relaxedFields: [...removed], fallbackCount: relaxed.count, note };
      outcome.fallbackRows = relaxed.rows;
      outcome.warnings.push(note + " Review the fallback rows; refine or re-run the query to adopt them.");
      // Field names and counts only — never raw log content.
      nlLog.info(`nl-search zero-result relaxation served a marked fallback`, {
        tenantId, relaxedFields: removed, fallbackCount: relaxed.count,
      });
      return outcome;
    }
  }
  outcome.warnings.push(
    "No matches found even after removing the AI-inferred source/category filters — this empty result was reviewed, not just model-shaped.",
  );
  return outcome;
}
