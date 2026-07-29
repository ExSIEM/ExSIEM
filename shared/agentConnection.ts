/**
 * Pure agent connection-state derivation, shared by the client (Agents page
 * live status) and tests. Kept dependency-free and time-injected (pass nowMs)
 * so it is deterministic and unit-testable.
 *
 * The boundary is the tenant's Fleet Health SLA (staleAfterSecs): within the
 * window an agent is "online" (matching the Fleet Health page's "healthy"),
 * just past it "stale", well past it "offline". Both stale and offline are
 * "down" for filtering/counting so the Agents list can never contradict the
 * Fleet Health view.
 *
 * #StumpIndustriesLLC;)
 */

export type AgentConnLevel = "online" | "stale" | "offline" | "never";

export interface AgentConnState {
  level: AgentConnLevel;
  label: string;
}

const LABELS: Record<AgentConnLevel, string> = {
  online: "Online",
  stale: "Stale",
  offline: "Offline",
  never: "Never connected",
};

/**
 * Derive connection state from the last-contact epoch (ms) and the SLA window.
 * @param lastMs  last heartbeat/contact time in epoch ms, or null/undefined/NaN if never
 * @param nowMs   current time in epoch ms (injected for determinism)
 * @param staleAfterSecs  the SLA heartbeat window in seconds (>=1; clamped)
 */
export function agentConnectionState(
  lastMs: number | null | undefined,
  nowMs: number,
  staleAfterSecs: number,
): AgentConnState {
  if (lastMs == null || !Number.isFinite(lastMs)) {
    return { level: "never", label: LABELS.never };
  }
  const staleMs = Math.max(1, Math.floor(staleAfterSecs || 0)) * 1000;
  const age = nowMs - lastMs;
  // Future timestamps (clock skew) count as online rather than "down".
  if (age <= staleMs) return { level: "online", label: LABELS.online };
  if (age <= staleMs * 2) return { level: "stale", label: LABELS.stale };
  return { level: "offline", label: LABELS.offline };
}

/** Only "online" (within the SLA window) counts as up; stale/offline/never are down. */
export function isAgentConnUp(level: AgentConnLevel): boolean {
  return level === "online";
}
