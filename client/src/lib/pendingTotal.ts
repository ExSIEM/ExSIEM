/**
 * A search total the page did not wait for.
 *
 * A row search whose window reaches into the archive shows its newest page at
 * once. Counting every match means reading the archive, and over more than
 * 200,000 archived events that is longer than a page should wait — so the
 * server returns the resident count as a floor ("at least 10,604") and marks it
 * `totalPending`: this floor can be completed. Until 2026-12-28 it stayed a
 * floor for good.
 *
 * The screen now asks again, for the total alone (`completeTotal` on
 * POST /api/exql/execute, with the query the server executed), and replaces
 * "at least N" with the number when it arrives. A big archive is counted a
 * slice at a time: a reply that is not finished says how far it got
 * (`plan.totalProgress`), the screen shows that and asks again from there, and
 * so on until the count is done — no request is held for minutes, and there is
 * no archive size past which the total stays a floor. If the count cannot be
 * made at all — a failed archive object — the floor stays, labelled as it was,
 * and the page stops asking.
 *
 * Pure: what to ask, and how to read the reply. tests/a-pending-total-is-completed.test.ts
 */
import type { SearchCompleteness } from "@shared/searchCompleteness";

export interface TotalProgress { before: string; start: string; counted: number }

export interface TotalHolder {
  /** How far the count has got, while it is being made. */
  totalProgress?: TotalProgress | null;
  query?: string;
  totalCount?: number;
  sweep?: unknown;
  hotStoreFallback?: unknown;
  completeness?: SearchCompleteness | null;
}

/** True when the result carries a floor the server said it can complete. */
export function totalCanBeCompleted(result: TotalHolder | null | undefined): boolean {
  return !!result && !result.sweep && !result.hotStoreFallback && typeof result.query === "string" && result.query.trim() !== ""
    && result.completeness?.totalIsLowerBound === true && result.completeness?.totalPending === true;
}

/** The body of the request that counts the total — from where the last one stopped, when there was one. */
export function totalRequestBody(result: TotalHolder): { query: string; completeTotal: true; totalCursor?: TotalProgress } {
  return { query: String(result.query), completeTotal: true, ...(result.totalProgress ? { totalCursor: result.totalProgress } : {}) };
}

const isProgress = (p: any): p is TotalProgress =>
  !!p && typeof p.before === "string" && typeof p.start === "string" && Number.isInteger(p.counted) && p.counted >= 0;

interface TotalReply { success?: boolean; totalCount?: number; plan?: { tiers?: readonly string[]; reason?: string; incomplete?: boolean; totalCountIsLowerBound?: boolean; degraded?: readonly unknown[]; totalPending?: boolean; totalProgress?: unknown } | null }

/**
 * The result after a reply. An exact reply replaces the floor and the receipt.
 * A reply that got further than the last one keeps the floor, records how far
 * (`totalProgress`), and leaves `totalPending` set — the page asks again.
 * Anything else — no progress, a refusal, a failed request — leaves the floor
 * as it was and clears `totalPending`, so the page stops.
 */
export function withTotalReply<T extends TotalHolder>(result: T, reply: TotalReply | null | undefined): T {
  const c = result.completeness;
  if (!c) return result;
  const { totalPending: _asked, ...rest } = c;
  const plan = reply?.plan;
  const n = Number(reply?.totalCount);
  const exact = reply?.success === true && !!plan && plan.totalCountIsLowerBound !== true && plan.incomplete !== true && !(plan.degraded?.length)
    && Number.isFinite(n) && n >= (result.totalCount ?? 0);
  if (!exact) {
    const p = reply?.success === true && plan?.totalPending === true ? plan.totalProgress : null;
    const prev = result.totalProgress ?? null;
    // Further on: a later point reached (an earlier `before`), or more counted.
    if (isProgress(p) && (!prev || p.before < prev.before || p.counted > prev.counted)) return { ...result, totalProgress: p };
    return { ...result, totalProgress: null, completeness: rest };
  }
  return {
    ...result, totalCount: n, totalProgress: null,
    completeness: { ...rest, totalIsLowerBound: false, tiers: [...(plan!.tiers ?? rest.tiers)], reason: plan!.reason ?? rest.reason },
  };
}
