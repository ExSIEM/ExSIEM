/**
 * A periodic sweep that caps its work-list, and says nothing, has silently
 * stopped doing its job for everything past the cap.
 *
 * The pattern is everywhere in the background engines:
 *
 *     const allTenants = await db.select({ id: tenants.id }).from(tenants).limit(5000);
 *     for (const t of allTenants) { ...enforce retention... }
 *
 * The cap is defensible — an unbounded fan-out inside a `setInterval` is worse.
 * What is not defensible is that nothing anywhere records that the cap was hit.
 * Tenant 5001 simply never has its data purged, its dark log sources noticed, or
 * its out-of-box rules installed, and the only symptom is an absence: a table
 * that grows forever, an alert that never arrives. Absences do not page anyone.
 *
 * Two properties make this worse than an ordinary cap:
 *
 *   - There is no ORDER BY, so *which* rows fall past the cap is Postgres heap
 *     order. It is stable enough that the same tenants stay excluded run after
 *     run, and unstable enough (after a VACUUM, an UPDATE, a new page) that the
 *     set can change without anything changing in the configuration.
 *   - The caps are 5000 tenants and 5000 sources. An MSSP *is* thousands of
 *     tenants, and one seeded deployment creates 300 ingestion sources per
 *     tenant — seventeen tenants is enough to cross it.
 *
 * `takeCapped` makes hitting the cap an EVENT rather than a silence. It does not
 * remove the cap: capping is the correct behaviour, and raising a limit until it
 * stops hurting is how an interval job turns into an outage. It makes the cap
 * observable, so the operator can raise it deliberately.
 *
 * Detection is EXACT, not a `length >= cap` heuristic. Call sites fetch
 * `cap + 1` rows via `probe(cap)`; more than `cap` coming back means at least
 * one row was excluded, and exactly `cap` means full coverage. A `>= cap`
 * comparison would fire a false alarm on the one deployment that has precisely
 * 5000 tenants — and false alarms on a coverage-gap signal are exactly how a
 * real coverage gap gets ignored.
 *
 * Note what is deliberately NOT reported: how many rows were skipped. The +1
 * probe knows only "at least one". Reporting `rows.length - cap` would print a
 * confident `1` for a deployment missing forty thousand tenants.
 */

import { createChildLogger } from "./logger";

const log = createChildLogger("sweep-coverage");

/** Re-log a still-open gap at most this often, per sweep. */
const WARN_INTERVAL_MS = 5 * 60 * 1000;

export interface SweepGap {
  /** Stable identifier, e.g. "retention:tenants". */
  sweep: string;
  /** The cap that was hit. */
  cap: number;
  /** How many times this sweep has run truncated since process start. */
  hits: number;
  /** Epoch ms of the most recent truncated run. */
  lastAt: number;
}

const gaps = new Map<string, SweepGap & { lastWarnAt: number }>();

/**
 * The LIMIT a capped sweep should actually issue: one more than the cap, so a
 * single extra row distinguishes "exactly full" from "there is more".
 */
export function probe(cap: number): number {
  return cap + 1;
}

/**
 * Trim a `probe(cap)`-sized result down to `cap`, recording and logging a
 * coverage gap if the extra row came back.
 *
 * Returns the rows the caller should actually process, so a call site cannot
 * accidentally act on the probe row.
 */
// Typed as `A extends readonly any[]` rather than `T[]`: drizzle's awaited select
// result is not a bare array type, and inferring the element through `T[]`
// collapses every row to `unknown` at the call site. Capturing the whole array
// type preserves the caller's row shape exactly.
export function takeCapped<A extends readonly any[]>(rows: A, cap: number, sweep: string, what: string): A {
  if (rows.length <= cap) {
    // A sweep that recovers (cap raised, tenants removed) should stop being
    // reported as an open gap; the cumulative `hits` count survives, because a
    // gap that opened and closed still means work was skipped while it was open.
    const prior = gaps.get(sweep);
    if (prior) prior.lastAt = 0;
    return rows;
  }

  const now = Date.now();
  const entry = gaps.get(sweep) ?? { sweep, cap, hits: 0, lastAt: 0, lastWarnAt: 0 };
  entry.cap = cap;
  entry.hits++;
  entry.lastAt = now;

  if (now - entry.lastWarnAt >= WARN_INTERVAL_MS) {
    entry.lastWarnAt = now;
    // ERROR, not warn. "Some of your tenants are not covered by retention
    // enforcement" is not a condition an operator should have to go looking for.
    log.error(
      `COVERAGE GAP: the '${sweep}' sweep hit its ${cap}-row cap. ` +
      `At least one ${what} was NOT processed this cycle and will not be until the cap is raised. ` +
      `This is silent by nature — the symptom is work that never happens, not an error. ` +
      `(occurrence ${entry.hits} since start)`,
    );
  }

  gaps.set(sweep, entry);
  return rows.slice(0, cap) as unknown as A;
}

/** Every sweep that has ever run truncated, for /metrics and health surfaces. */
export function getSweepCoverageGaps(): SweepGap[] {
  return [...gaps.values()].map(({ sweep, cap, hits, lastAt }) => ({ sweep, cap, hits, lastAt }));
}

/** Test seam: forget all recorded gaps. */
export function _resetSweepCoverage(): void {
  gaps.clear();
}
