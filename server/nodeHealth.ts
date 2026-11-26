/**
 * What this process knows to be wrong with itself, as a small map of numbers.
 *
 * Two kinds of fault used to be a line in a log and nothing else: an ingest
 * listener that is not open, and a background job that has stopped running.
 * Whichever worker they happen in, an operator asks a DIFFERENT worker — the
 * one answering the API — so the facts are kept here, sent with each worker's
 * statistics (server/cluster.ts) and merged there.
 *
 * Keys:
 *   listener_down:<name>   1 while that listener should be open and is not
 *   cycle_stalled:<name>   1 while that background job is stuck
 *   cycle_stalls:<name>    how many times it has been found stuck since start
 *
 * No imports: this is read by the cluster module and written by modules that
 * the cluster module must not load.
 */

const facts = new Map<string, number>();

/** Record a fact. A gauge set to 0 is removed, so the map holds only what is wrong (and counters). */
export function setHealthFact(key: string, value: number): void {
  if (!Number.isFinite(value) || value === 0) facts.delete(key);
  else facts.set(key, value);
}

export function getHealthFact(key: string): number { return facts.get(key) ?? 0; }

/** This process's facts, for the statistics message. */
export function localHealthFacts(): Record<string, number> { return Object.fromEntries(facts); }

const KEY_OK = /^[a-z_]{1,24}:[\w.\-]{1,64}$/;

/** Keep only well-formed facts from another process: at most 200, numeric, with a key this module could have written. */
export function sanitiseHealthFacts(raw: unknown): Record<string, number> {
  const out: Record<string, number> = {};
  if (!raw || typeof raw !== "object") return out;
  let n = 0;
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (n >= 200) break;
    const num = Number(v);
    if (!KEY_OK.test(k) || !Number.isFinite(num) || num <= 0) continue;
    out[k] = num; n++;
  }
  return out;
}

/** Merge facts from several processes: the largest value of each key. */
export function mergeHealthFacts(all: Array<Record<string, number> | undefined>): Record<string, number> {
  const out: Record<string, number> = {};
  for (const one of all) {
    if (!one) continue;
    for (const [k, v] of Object.entries(one)) if (!(k in out) || v > out[k]) out[k] = v;
  }
  return out;
}

export interface NodeHealthSummary {
  /** Ingest listeners that should be open and are not, by name. */
  listenersDown: string[];
  /** The `background_jobs` component of the health endpoint. */
  backgroundJobs: { status: "healthy" | "degraded"; stalled: string[]; stallsSinceStart: number };
}

export function summariseNodeHealth(f: Record<string, number>): NodeHealthSummary {
  const named = (prefix: string) => Object.keys(f).filter((k) => k.startsWith(prefix) && f[k] > 0).map((k) => k.slice(prefix.length)).sort();
  const stalled = named("cycle_stalled:");
  let stalls = 0;
  for (const [k, v] of Object.entries(f)) if (k.startsWith("cycle_stalls:")) stalls += v;
  return {
    listenersDown: named("listener_down:"),
    backgroundJobs: { status: stalled.length > 0 ? "degraded" : "healthy", stalled, stallsSinceStart: stalls },
  };
}
