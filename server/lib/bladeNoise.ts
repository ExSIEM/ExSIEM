/**
 * BLADE (UEBA) offense noise valves — the pure decision half.
 *
 * A fresh estate put 1,484 open BLADE offenses (and 1,648 auto-created cases)
 * into the queues within nine hours of first boot: thin baselines make every
 * entity look anomalous, BLADE titles carry the entity id so the exact-title
 * stitch rightly cannot collapse distinct entities, and each high/critical
 * offense drags a case with it. No analyst triages behavioral anomalies at
 * ~190/hour — past a point they stop being signal.
 *
 * Both valves shape only offense/case MINTING. Every anomaly still persists
 * as an alert, and absorbing a recurrence into an existing offense is never
 * gated. Dependency-free so the gate is unit-testable without a database;
 * uebaEngine owns the counters, the estate-age probe, and the wiring.
 *
 *   BLADE_BASELINE_WARMUP_DAYS  (default 7; 0 disables) — estates younger
 *     than this mint offenses only for CRITICAL anomalies.
 *   BLADE_OFFENSE_MAX_PER_CYCLE (default 10; 0 disables) — at most N new
 *     BLADE offenses per tenant per 5-minute sweep.
 *
 * #StumpIndustriesLLC;)
 */

export function bladeWarmupDays(): number {
  const raw = process.env.BLADE_BASELINE_WARMUP_DAYS;
  if (raw === undefined || raw === "") return 7;
  const n = parseInt(raw, 10);
  return Number.isFinite(n) && n >= 0 ? n : 7;
}

export function bladeOffenseMaxPerCycle(): number {
  const raw = process.env.BLADE_OFFENSE_MAX_PER_CYCLE;
  if (raw === undefined || raw === "") return 10;
  const n = parseInt(raw, 10);
  return Number.isFinite(n) && n >= 0 ? n : 10;
}

/**
 * May a BLADE anomaly of `severity` mint a NEW offense right now?
 * `estateAgeDays` null means the estate age is unknown (probe failed) —
 * unknown never suppresses a detection.
 */
export function bladeOffenseGate(
  severity: string,
  estateAgeDays: number | null,
  createdThisCycle: number,
): { allowed: boolean; reason?: "warmup" | "cycle_cap" } {
  const cap = bladeOffenseMaxPerCycle();
  if (cap > 0 && createdThisCycle >= cap) return { allowed: false, reason: "cycle_cap" };
  const warm = bladeWarmupDays();
  if (warm > 0 && estateAgeDays !== null && estateAgeDays < warm && severity !== "critical") {
    return { allowed: false, reason: "warmup" };
  }
  return { allowed: true };
}
