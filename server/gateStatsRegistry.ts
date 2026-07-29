/**
 * Thin registry that breaks the circular dependency between cluster.ts and logGate.ts.
 * cluster.ts imports this (no db dependency) to read gate stats from workers.
 * logGate.ts calls registerGateStats() once after it is loaded in the worker.
 *
 * #StumpIndustriesLLC;)
 */

type GateStatsFn = () => Record<string, unknown>;

let _getStats: GateStatsFn = () => ({});

export function registerGateStats(fn: GateStatsFn): void {
  _getStats = fn;
}

export function getRegisteredGateStats(): Record<string, unknown> {
  return _getStats();
}
