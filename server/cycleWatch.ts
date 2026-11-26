/**
 * A background job that has stopped running is noticed, reported and let go.
 *
 * Nearly every background job guards against overlapping itself:
 *
 *     if (running) return;
 *     running = true;
 *     try { … } finally { running = false; }
 *
 * That guard turns one run that never finishes — an awaited promise that
 * never settles — into a job that never runs again: every later tick sees
 * `running` and returns, for the life of the process, and nothing says so.
 * Database and HTTP calls are bounded (pool timeouts; every `fetch` carries a
 * limit, tests/every-outbound-call-is-bounded.test.ts), so this should not
 * happen. "Should not" is why it has to be watched.
 *
 * The guard line becomes
 *
 *     if (watch.busy(running)) return;
 *
 * and everything else stays as it was. `busy()` answers false when the job is
 * free, and starts its clock. It answers true while a run is in progress —
 * until that run has been going for longer than the job's limit. Then it
 * records a stall, says so in the log and in the node's health
 * (server/nodeHealth.ts), and answers false ONCE: the tick that found the job
 * stuck runs it. The stuck run is abandoned, not cancelled; if it does finish
 * later it will clear the flag under the new run, and one further tick may
 * overlap it. The limits are set far above any honest run so that this is the
 * rare case it is meant for.
 */
import { setHealthFact } from "./nodeHealth";

export interface CycleState {
  name: string;
  limitMs: number;
  /** When the run now in progress (or the last one) passed the guard. 0 = never. */
  startedAt: number;
  runs: number;
  skipped: number;
  stalls: number;
  /** True from the tick that found it stuck until a later tick finds it free. */
  stalled: boolean;
  lastStallAt: number;
}

export interface CycleWatch {
  /** Use in the overlap guard: `if (watch.busy(flag)) return;` */
  busy(flag: boolean): boolean;
  state(): CycleState;
}

const registry = new Map<string, CycleState>();

/** Fifteen minutes: far above a sweep that is bounded by a statement timeout. */
export const DEFAULT_CYCLE_LIMIT_MS = 15 * 60_000;
/** For jobs whose honest run can be long: retention, tiering, mirror syncs, scoring passes. */
export const LONG_CYCLE_LIMIT_MS = 2 * 60 * 60_000;

type LogFn = (message: string) => void;
let report: LogFn = (m) => { console.error(m); };
/** The process's logger, given once at start so this module imports nothing heavy. */
export function setCycleWatchLogger(fn: LogFn): void { report = fn; }

export function cycleWatch(name: string, opts: { limitMs?: number; now?: () => number } = {}): CycleWatch {
  const now = opts.now ?? Date.now;
  const st: CycleState = registry.get(name) ?? { name, limitMs: opts.limitMs ?? DEFAULT_CYCLE_LIMIT_MS, startedAt: 0, runs: 0, skipped: 0, stalls: 0, stalled: false, lastStallAt: 0 };
  registry.set(name, st);
  return {
    busy(flag: boolean): boolean {
      const t = now();
      if (!flag) {
        if (st.stalled) { st.stalled = false; setHealthFact(`cycle_stalled:${name}`, 0); }
        st.startedAt = t; st.runs++;
        return false;
      }
      if (st.startedAt > 0 && t - st.startedAt > st.limitMs) {
        st.stalls++; st.stalled = true; st.lastStallAt = t;
        setHealthFact(`cycle_stalled:${name}`, 1);
        setHealthFact(`cycle_stalls:${name}`, st.stalls);
        try {
          report(`[CycleWatch] background job "${name}" has been running for ${Math.round((t - st.startedAt) / 60_000)} min (limit ${Math.round(st.limitMs / 60_000)} min) and every tick since has been skipped — treating that run as stuck and starting a new one (stall #${st.stalls})`);
        } catch { /* reporting must not stop the job */ }
        st.startedAt = t; st.runs++;
        return false;
      }
      st.skipped++;
      return true;
    },
    state: () => ({ ...st }),
  };
}

/** Every watched job, for health, metrics and tests. */
export function getCycleStates(): CycleState[] { return [...registry.values()].map((s) => ({ ...s })); }
