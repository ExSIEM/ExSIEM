/**
 * A Log Search row, attached to a case as evidence — in one click.
 *
 * The loop this closes: a case's Observables panel pivots into Log Search
 * (client/src/lib/observables.ts), the analyst finds the line that proves
 * something, and then — until now — copied it, went back to the case, opened
 * Add Evidence, chose "Log Snippet", pasted, typed a title, saved. Five
 * interactions and a clipboard per line, for the most common thing an analyst
 * does with a search result.
 *
 * These are plain functions so the gate can DRIVE the exact request the page
 * issues against the real route (POST /api/cases/:id/evidence) rather than
 * pin its spelling: the body built here is what is sent, byte for byte.
 */

/** The parts of a search row the evidence is built from. */
export interface EvidenceSourceLog {
  id: string;
  timestamp: string;
  source: string;
  message: string;
  /** The verbatim line the device sent, when the row still carries one. */
  raw?: string | null;
  /**
   * The tenant the row actually came from (M-102-05). A granted MSSP analyst
   * sweeping another tenant while a case is open in their own can attach that
   * tenant's row with zero recorded provenance of where it originated — not a
   * read-access bypass (the row was already visible under the analyst's
   * grant), but the evidence trail then lies about its own origin. Every row
   * the search routes return carries its tenantId; this just carries it one
   * step further, into the evidence body.
   */
  tenantId: string;
}

/** What POST /api/cases/:id/evidence receives. Mirrors the route's whitelist. */
export interface LogEvidenceBody {
  evidenceType: "log_snippet";
  title: string;
  description: string;
  content: string;
  source: string;
  /** The tenant the log row came from — may differ from the case's own tenant. */
  sourceTenantId: string;
}

const TITLE_MAX = 140;

/**
 * Build the evidence body for a row. `content` is the RAW line when the row
 * has one — every other field on a row is a parser derivation of it, so the
 * raw line is the only thing that is evidence — and the parsed message only
 * when no raw payload was retained. `source` says exactly which row, at what
 * time, from which device, so the evidence can be found again; `description`
 * records the query that surfaced it, so the next reader can re-run it.
 */
export function evidenceFromLog(log: EvidenceSourceLog, query: string | null | undefined): LogEvidenceBody {
  const message = (log.message ?? "").trim();
  const headline = message.length > TITLE_MAX ? message.slice(0, TITLE_MAX - 1) + "…" : message;
  const q = (query ?? "").trim();
  return {
    evidenceType: "log_snippet",
    title: `${log.source}: ${headline || "(no message)"}`,
    description: q ? `Attached from Log Search — query: ${q}` : "Attached from Log Search",
    content: (log.raw && log.raw.trim()) ? log.raw : message,
    source: `log ${log.id} @ ${log.timestamp} (${log.source})`,
    sourceTenantId: log.tenantId,
  };
}

/** The endpoint the row is attached through. */
export function caseEvidenceUrl(caseId: string): string {
  return `/api/cases/${encodeURIComponent(caseId)}/evidence`;
}

export const MY_CASES_LIMIT = 20;

/**
 * The cases the picker offers when the search did not start from a case: my
 * open cases, highest triage score first — the same list the landing page's
 * MINE cell reads, wider. Someone else's case is reachable by pivoting from
 * it, which is the case that carries `?case=` into the search.
 */
export function myOpenCasesUrl(userId: string): string {
  return `/api/cases?assignedTo=${encodeURIComponent(userId)}&active=true&limit=${MY_CASES_LIMIT}`;
}
