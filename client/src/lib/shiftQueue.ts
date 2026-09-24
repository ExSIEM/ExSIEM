/**
 * The three questions an analyst asks at the start of a shift, as requests.
 *
 *   · What is MINE?      — open cases assigned to me, highest triage score first
 *   · What is WAITING?   — open cases nobody owns (the pool Take next draws from)
 *   · What is AT RISK?   — open cases whose SLA runs out in the next four hours
 *
 * The landing page used to answer none of them. It listed offenses — the raw
 * detections — and nothing about the case queue that the rest of the product
 * ranks, assigns and times, so the shift started on a screen that could not
 * say "you have three, two are waiting, one is about to breach". Analysts went
 * to /cases to find that out, which is a click that should not exist.
 *
 * Kept as plain functions so a gate can drive the EXACT requests the page
 * issues against the real routes, rather than pinning their spelling.
 *
 * #StumpIndustriesLLC;)
 */

export interface ShiftQueries {
  /** My open cases, top of the queue first. */
  mine: string;
  /** One row is enough — the COUNT comes back in X-Total-Count. */
  waiting: string;
  /** Open cases inside the four-hour SLA runway, soonest to breach first. */
  atRisk: string;
}

export const SHIFT_LIST_LIMIT = 3;

export function shiftQueries(userId: string): ShiftQueries {
  const me = encodeURIComponent(userId);
  return {
    mine: `/api/cases?assignedTo=${me}&active=true&limit=${SHIFT_LIST_LIMIT}`,
    waiting: `/api/cases?unassigned=true&active=true&limit=1`,
    atRisk: `/api/cases?sla=at_risk&active=true&limit=${SHIFT_LIST_LIMIT}`,
  };
}

/**
 * GET /api/cases reports the size of the whole filtered set in X-Total-Count
 * (counted in SQL — not the length of the page). A missing or unreadable
 * header yields 0 rather than NaN, so a badge never renders "NaN waiting".
 */
export function readTotal(res: { headers: { get(name: string): string | null } }): number {
  const raw = res.headers.get("X-Total-Count");
  const n = raw === null ? NaN : Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}
