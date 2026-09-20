/**
 * ExSIEM Fleet Health SLA + Stale-Agent Detection (Wave 8b)
 * ==========================================================
 *
 * Agents heartbeat and self-report resource health (server/routes.ts
 * POST /api/agents/heartbeat). Nothing, until now, WATCHED for an agent that
 * goes silent — crashed, killed, network-partitioned, or deliberately disabled
 * by an attacker who owns the box — or one that reports degraded resource
 * health. This module is that watcher.
 *
 * HEALTH MODEL (two signals, one column):
 *   - HEARTBEAT-DERIVED: on each heartbeat the route derives healthy|degraded
 *     from the reported cpu/ram/disk vs the tenant policy thresholds and stores
 *     it in `lastHealth.derivedStatus` + the `healthStatus` column.
 *   - SWEEP-DERIVED: sweepAgentHealth() runs on the same ~60s interval as the
 *     active-response TTL sweep (server/index.ts). If an agent missed its
 *     heartbeat window (now - lastHeartbeatAt > staleAfterSecs) it is marked
 *     'stale'. When it heartbeats again it returns to healthy/degraded.
 *
 * TRANSITION-DEBOUNCED ALERTING: findings flow through the NORMAL alert
 * pipeline (storage.createAlert → triage, notifications, dashboards) — not a
 * bespoke channel. Alerts fire only on a STATE TRANSITION (healthy→stale,
 * healthy→degraded, and recovery back to healthy), tracked via a
 * `lastHealth.alertedState` marker. A permanently-dead agent is therefore
 * alerted ONCE, not every 60s.
 *
 * AUTO-QUARANTINE — honest scope (DEFAULT OFF):
 *   You cannot remotely quarantine a host whose agent is already DEAD — a
 *   silent agent can't receive or execute an isolate_host command. So:
 *     - SILENT (stale) agent  → detect + alert + status-change ONLY.
 *     - REACHABLE-but-FLAGGED → if the tenant policy opts in
 *       (autoQuarantineOnTamper) and the agent is still heartbeating AND has a
 *       recent tamper signal (Wave 4b self-protect), enqueue an isolate_host
 *       active-response action (reusing computeActionSignature + createAgentAction).
 *   This is DEFAULT OFF and gated on reachability precisely because containment
 *   is only meaningful while the agent can still act on it.
 *
 * #StumpIndustriesLLC;)
 */

import { computeActionSignature } from "./activeResponse";
import type { InsertAlert } from "@shared/schema";

export type HealthStatus = "healthy" | "degraded" | "stale" | "never_reported" | "unknown";

/**
 * Grace period before an agent that has NEVER heartbeated is called out.
 *
 * The heartbeat SLA itself (default 300s) is the right clock for an agent that
 * was working and stopped, but a fresh install can legitimately take longer than
 * that — package install, service start, a reboot. Floor the never-reported
 * window at 15 minutes so a slow rollout does not page, while an install that
 * genuinely failed still surfaces the same hour.
 */
export const NEVER_REPORTED_GRACE_SECS = 900;

// The policy shape the sweep needs — a subset of AgentHealthPolicy so the sweep
// works with either a persisted row or the defaults.
export interface HealthPolicyLike {
  staleAfterSecs: number;
  degradedCpuPct: number;
  degradedRamPct: number;
  degradedDiskPct: number;
  autoQuarantineOnTamper: boolean;
  enabled: boolean;
}

export const DEFAULT_HEALTH_POLICY: HealthPolicyLike = {
  staleAfterSecs: 300,       // 5 min of missed heartbeats → stale
  degradedCpuPct: 90,
  degradedRamPct: 90,
  degradedDiskPct: 90,
  autoQuarantineOnTamper: false,
  enabled: true,
};

/** Coerce a persisted policy row (or undefined) into a complete HealthPolicyLike. */
export function resolveHealthPolicy(row: Partial<HealthPolicyLike> | null | undefined): HealthPolicyLike {
  if (!row) return { ...DEFAULT_HEALTH_POLICY };
  const num = (v: any, d: number) => (typeof v === "number" && Number.isFinite(v) ? v : d);
  return {
    staleAfterSecs: num(row.staleAfterSecs, DEFAULT_HEALTH_POLICY.staleAfterSecs),
    degradedCpuPct: num(row.degradedCpuPct, DEFAULT_HEALTH_POLICY.degradedCpuPct),
    degradedRamPct: num(row.degradedRamPct, DEFAULT_HEALTH_POLICY.degradedRamPct),
    degradedDiskPct: num(row.degradedDiskPct, DEFAULT_HEALTH_POLICY.degradedDiskPct),
    autoQuarantineOnTamper: row.autoQuarantineOnTamper === true,
    enabled: row.enabled !== false,
  };
}

export interface HealthMetrics {
  cpuPercent?: number;
  ramPercent?: number;
  diskPercent?: number;
  queueDepth?: number;
  version?: string;
  tamper?: boolean;
}

/**
 * Pull health metrics out of a heartbeat body, tolerating both the compact
 * `{ health: { cpuPercent, ramPercent, diskPercent } }` shape and the agent's
 * native metric field names (`cpu_percent`, `ram_percent`, `disk_percent`).
 * Missing metrics are simply absent — an old agent that reports no resource
 * metrics still gets staleness monitoring; it just can't be flagged 'degraded'.
 */
export function normalizeHealthMetrics(body: any): HealthMetrics {
  const h = (body && typeof body === "object" && body.health && typeof body.health === "object") ? body.health : body || {};
  const pick = (...keys: string[]): number | undefined => {
    for (const k of keys) {
      const v = h?.[k];
      if (typeof v === "number" && Number.isFinite(v)) return v;
    }
    return undefined;
  };
  const out: HealthMetrics = {
    cpuPercent: pick("cpuPercent", "cpu_percent", "cpu"),
    ramPercent: pick("ramPercent", "ram_percent", "memPercent", "mem_percent", "ram"),
    diskPercent: pick("diskPercent", "disk_percent", "disk"),
    queueDepth: typeof body?.queueDepth === "number" ? body.queueDepth : pick("queueDepth"),
    version: typeof body?.version === "string" ? body.version : (typeof h?.version === "string" ? h.version : undefined),
  };
  const tamper = body?.tamper ?? h?.tamper;
  if (typeof tamper === "boolean") out.tamper = tamper;
  return out;
}

export interface DerivedHealth {
  status: "healthy" | "degraded";
  healthy: boolean;
  degradedReasons: string[];
}

/** Derive healthy|degraded from reported metrics vs the tenant thresholds. */
export function deriveHeartbeatHealth(metrics: HealthMetrics, policy: HealthPolicyLike): DerivedHealth {
  const reasons: string[] = [];
  if (typeof metrics.cpuPercent === "number" && metrics.cpuPercent >= policy.degradedCpuPct) {
    reasons.push(`cpu ${Math.round(metrics.cpuPercent)}% >= ${policy.degradedCpuPct}%`);
  }
  if (typeof metrics.ramPercent === "number" && metrics.ramPercent >= policy.degradedRamPct) {
    reasons.push(`ram ${Math.round(metrics.ramPercent)}% >= ${policy.degradedRamPct}%`);
  }
  if (typeof metrics.diskPercent === "number" && metrics.diskPercent >= policy.degradedDiskPct) {
    reasons.push(`disk ${Math.round(metrics.diskPercent)}% >= ${policy.degradedDiskPct}%`);
  }
  const healthy = reasons.length === 0;
  return { status: healthy ? "healthy" : "degraded", healthy, degradedReasons: reasons };
}

/**
 * Build the `lastHealth` jsonb blob a heartbeat persists. The sweep-owned
 * markers (`prevAlertedState` debounce, `prevQuarantineEnqueued` auto-quarantine
 * latch) are carried through untouched so the heartbeat writer never clobbers
 * them — otherwise the next sweep re-fires the corresponding action.
 */
export function buildLastHealth(
  metrics: HealthMetrics,
  policy: HealthPolicyLike,
  now: Date,
  prevAlertedState?: HealthStatus,
  prevQuarantineEnqueued?: boolean,
): Record<string, any> {
  const derived = deriveHeartbeatHealth(metrics, policy);
  return {
    cpuPercent: metrics.cpuPercent ?? null,
    ramPercent: metrics.ramPercent ?? null,
    diskPercent: metrics.diskPercent ?? null,
    queueDepth: metrics.queueDepth ?? null,
    version: metrics.version ?? null,
    tamper: metrics.tamper === true ? true : undefined,
    reportedAt: now.toISOString(),
    healthy: derived.healthy,
    derivedStatus: derived.status,
    degradedReasons: derived.degradedReasons,
    // Preserve the sweep-owned markers across heartbeat writes. Dropping
    // quarantineEnqueued let the next sweep see alreadyQuarantined=false and
    // re-enqueue isolate_host on every heartbeat for one sustained tamper.
    ...(prevAlertedState ? { alertedState: prevAlertedState } : {}),
    ...(prevQuarantineEnqueued ? { quarantineEnqueued: true } : {}),
  };
}

// ── The sweep ──────────────────────────────────────────────────────────────

// Minimal storage surface the sweep depends on — keeps it unit-testable against
// MemStorage or a mock.
export interface HealthSweepStorage {
  listAllAgents(): Promise<any[]>;
  getAgentHealthPolicy(tenantId: string): Promise<any | undefined>;
  updateAgent(id: string, updates: any): Promise<any>;
  createAlert(alert: InsertAlert): Promise<any>;
  getAgentActivity(agentId: string, limit?: number): Promise<any[]>;
  createAgentAction(action: any): Promise<any>;
}

export interface SweepOptions {
  storage: HealthSweepStorage;
  now?: Date;
  log?: (msg: string, meta?: any) => void;
  // Injectable tamper detector (defaults to recent agent-activity / lastHealth
  // flag). Returns true if the agent has a recent tamper signal.
  hasRecentTamper?: (agent: any, policy: HealthPolicyLike, now: Date) => Promise<boolean> | boolean;
}

export interface SweepResult {
  swept: number;
  transitions: number;
  staleAlerts: number;
  degradedAlerts: number;
  recoveries: number;
  quarantinesEnqueued: number;
}

/** Default tamper signal: a recent `agent_tamper` activity, or a heartbeat that
 *  carried a tamper flag. The wiring of the Wave 4b self-protect log
 *  (source `agent-selfprotect`, category `agent-tamper`) into an `agent_tamper`
 *  activity is the integration point; this reader is the consumer. */
async function defaultHasRecentTamper(
  storage: HealthSweepStorage,
  agent: any,
  policy: HealthPolicyLike,
  now: Date,
): Promise<boolean> {
  if ((agent?.lastHealth as any)?.tamper === true) return true;
  try {
    const acts = await storage.getAgentActivity(agent.id, 50);
    const windowMs = Math.max(policy.staleAfterSecs, 600) * 1000;
    for (const a of acts) {
      const type = String(a?.activityType ?? "");
      const isTamper = type === "agent_tamper" || (a?.metadata as any)?.tamper === true;
      if (!isTamper) continue;
      const ts = a?.timestamp ? new Date(a.timestamp).getTime() : 0;
      if (now.getTime() - ts <= windowMs) return true;
    }
  } catch { /* activity read failures never block the sweep */ }
  return false;
}

/** Compute the health status an agent SHOULD have right now (pre-alert). */
export function computeDesiredStatus(agent: any, policy: HealthPolicyLike, now: Date): HealthStatus {
  const lastHb = agent?.lastHeartbeatAt ? new Date(agent.lastHeartbeatAt).getTime() : null;
  if (!lastHb) {
    // An agent that has never heartbeated used to return "unknown" unconditionally
    // and the sweep skipped it — so an agent enrolled and never started was
    // PERMANENTLY invisible to the watcher whose whole job is spotting a silent
    // agent. Measured: an active agent enrolled 30 days ago with lastHeartbeatAt
    // NULL produced zero alerts while a genuinely-stale peer produced one.
    //
    // The original rationale — rows predating the SLA column — is real, but
    // `createdAt` distinguishes the two: a legacy row is old AND was reporting
    // before (it will heartbeat again within one interval), whereas a failed
    // install is old and never reported at all. Clock from enrolment, with a
    // grace window so a slow rollout stays quiet.
    const enrolled = agent?.createdAt ? new Date(agent.createdAt).getTime() : null;
    if (!enrolled || !Number.isFinite(enrolled)) return "unknown";
    const graceMs = Math.max(policy.staleAfterSecs, NEVER_REPORTED_GRACE_SECS) * 1000;
    return now.getTime() - enrolled > graceMs ? "never_reported" : "unknown";
  }
  if (now.getTime() - lastHb > policy.staleAfterSecs * 1000) return "stale";
  const derived = (agent?.lastHealth as any)?.derivedStatus;
  if (derived === "degraded") return "degraded";
  if (derived === "healthy") return "healthy";
  // Reachable but no derived resource status yet — treat as healthy.
  return "healthy";
}

export async function sweepAgentHealth(opts: SweepOptions): Promise<SweepResult> {
  const { storage } = opts;
  const now = opts.now ?? new Date();
  const log = opts.log ?? (() => {});
  const result: SweepResult = {
    swept: 0, transitions: 0, staleAlerts: 0, degradedAlerts: 0, recoveries: 0, quarantinesEnqueued: 0,
  };

  const agents = await storage.listAllAgents();
  const policyCache = new Map<string, HealthPolicyLike>();

  for (const agent of agents) {
    // Only monitor live agents — never nag about revoked/suspended/inactive ones.
    if (agent?.status !== "active") continue;
    result.swept++;

    let policy = policyCache.get(agent.tenantId);
    if (!policy) {
      const row = await storage.getAgentHealthPolicy(agent.tenantId).catch(() => undefined);
      policy = resolveHealthPolicy(row);
      policyCache.set(agent.tenantId, policy);
    }
    if (!policy.enabled) continue; // SLA switched off for this tenant

    const desired = computeDesiredStatus(agent, policy, now);
    if (desired === "unknown") continue; // nothing to say about an agent that never reported

    const prevAlerted: HealthStatus = ((agent?.lastHealth as any)?.alertedState as HealthStatus) || "healthy";
    const updates: any = {};
    if (agent.healthStatus !== desired) updates.healthStatus = desired;

    if (desired !== prevAlerted) {
      // ── State transition → raise ONE alert through the normal pipeline ──
      result.transitions++;
      let raised = false;
      if (desired === "never_reported") {
        await raiseAlert(storage, agent, {
          title: `Agent never reported: ${agent.name} on ${agent.hostname ?? "unknown host"}`,
          description:
            `Agent "${agent.name}" (host ${agent.hostname ?? "unknown"}) was enrolled ` +
            `${agent.createdAt ? new Date(agent.createdAt).toISOString() : "at an unknown time"} and has NEVER sent a ` +
            `heartbeat. This is an onboarding failure, not a live outage: the installer did not complete, the service ` +
            `was never started or is failing to start, or egress to this platform is blocked from that host. Until it ` +
            `is fixed the endpoint is entirely unmonitored — no telemetry, no active response — while the fleet view ` +
            `lists it as an active agent.`,
          severity: "high",
          mitre: ["T1562.001"], // Impair Defenses: Disable or Modify Tools
        });
        result.staleAlerts++;
        raised = true;
      } else if (desired === "stale") {
        await raiseAlert(storage, agent, {
          title: `Agent silent: ${agent.name} on ${agent.hostname ?? "unknown host"}`,
          description:
            `Agent "${agent.name}" (host ${agent.hostname ?? "unknown"}) stopped reporting. ` +
            `Last heartbeat: ${agent.lastHeartbeatAt ? new Date(agent.lastHeartbeatAt).toISOString() : "never"}. ` +
            `It missed its ${policy.staleAfterSecs}s heartbeat SLA. Possible causes: (1) the agent crashed or ` +
            `was killed, (2) a network partition, (3) the host powered off, or (4) an attacker disabled the ` +
            `agent on a compromised host. A silent agent cannot be remotely quarantined — investigate the host directly.`,
          severity: "high",
          mitre: ["T1562.001"], // Impair Defenses: Disable or Modify Tools
        });
        result.staleAlerts++;
        raised = true;
      } else if (desired === "degraded") {
        const reasons = ((agent?.lastHealth as any)?.degradedReasons as string[]) || [];
        await raiseAlert(storage, agent, {
          title: `Agent degraded: ${agent.name} on ${agent.hostname ?? "unknown host"}`,
          description:
            `Agent "${agent.name}" (host ${agent.hostname ?? "unknown"}) reported degraded resource health` +
            (reasons.length ? ` — ${reasons.join("; ")}.` : ".") +
            ` The agent is still heartbeating; sustained resource pressure can drop events or slow detection.`,
          severity: "medium",
          mitre: [],
        });
        result.degradedAlerts++;
        raised = true;
      } else if (desired === "healthy" && (prevAlerted === "stale" || prevAlerted === "degraded" || prevAlerted === "never_reported")) {
        await raiseAlert(storage, agent, {
          title: `Agent recovered: ${agent.name} on ${agent.hostname ?? "unknown host"}`,
          description:
            `Agent "${agent.name}" (host ${agent.hostname ?? "unknown"}) recovered from ${prevAlerted.replace("_", " ")} and is ` +
            `heartbeating within SLA again.`,
          severity: "informational",
          mitre: [],
        });
        result.recoveries++;
        raised = true;
      }

      if (raised) {
        updates.lastHealth = { ...((agent.lastHealth as any) || {}), alertedState: desired };
        log(`agent ${agent.name} health ${prevAlerted} -> ${desired}`, { agentId: agent.id, tenantId: agent.tenantId });
      }
    }

    // ── Auto-quarantine (DEFAULT OFF, reachable-only) ──────────────────────────
    // Meaningful ONLY for an agent that is still reachable (not stale) and flagged
    // (tamper). A stale/silent agent can't execute the command, so we never try.
    if (policy.autoQuarantineOnTamper && desired !== "stale" && desired !== "never_reported") {
      const alreadyQuarantined = (agent?.lastHealth as any)?.quarantineEnqueued === true;
      // ONE detector, resolved ONCE, for both arms. Arming (enqueue + latch) and
      // re-arming (clear the latch) ask the same question — does this agent
      // carry a recent tamper signal right now? — and the two arms used to each
      // resolve their own copy of this closure, which is how they drift: change
      // the default in one and the latch never clears, or clears on a different
      // signal than the one that set it.
      const hasRecentTamper: NonNullable<SweepOptions["hasRecentTamper"]> =
        opts.hasRecentTamper ?? ((a, p, n) => defaultHasRecentTamper(storage, a, p, n));
      const tampered = await Promise.resolve(hasRecentTamper(agent, policy, now));
      if (tampered && !alreadyQuarantined) {
        await enqueueIsolate(storage, agent, now, log);
        result.quarantinesEnqueued++;
        const base = updates.lastHealth ?? { ...((agent.lastHealth as any) || {}) };
        base.quarantineEnqueued = true;
        updates.lastHealth = base;
      } else if (!tampered && alreadyQuarantined) {
        // Clear the latch once the agent is no longer tamper-flagged so a future
        // tamper re-arms auto-quarantine.
        const base = updates.lastHealth ?? { ...((agent.lastHealth as any) || {}) };
        delete base.quarantineEnqueued;
        updates.lastHealth = base;
      }
    }

    if (Object.keys(updates).length > 0) {
      await storage.updateAgent(agent.id, updates).catch((e: any) =>
        log(`failed to persist agent health for ${agent.id}: ${e?.message ?? e}`),
      );
    }
  }

  return result;
}

async function raiseAlert(
  storage: HealthSweepStorage,
  agent: any,
  spec: { title: string; description: string; severity: InsertAlert["severity"]; mitre: string[] },
): Promise<void> {
  try {
    await storage.createAlert({
      tenantId: agent.tenantId,
      title: spec.title,
      description: spec.description,
      severity: spec.severity,
      status: "new",
      category: "policy_violation",
      sourceLogIds: [],
      mitreTechniqueIds: spec.mitre,
      metadata: { source: "fleet-health", agentId: agent.id, hostname: agent.hostname ?? null },
    } as any);
  } catch { /* alert creation failure never stops the sweep */ }
}

/** Enqueue an isolate_host action, reusing the active-response signature scheme. */
async function enqueueIsolate(
  storage: HealthSweepStorage,
  agent: any,
  now: Date,
  log: (m: string, meta?: any) => void,
): Promise<void> {
  try {
    const createdAt = now;
    const params = {};
    const ttlSecs = 900;
    const signature = computeActionSignature({
      agentId: agent.id,
      actionType: "isolate_host",
      params,
      createdAt,
      ttlSecs,
    });
    await storage.createAgentAction({
      tenantId: agent.tenantId,
      agentId: agent.id,
      actionType: "isolate_host",
      params,
      status: "pending",
      reason: "Auto-quarantine: tamper detected on a reachable agent (fleet-health policy autoQuarantineOnTamper).",
      requestedBy: null,
      ttlSecs,
      signature,
      createdAt,
    } as any);
    log(`auto-quarantine: enqueued isolate_host for ${agent.name}`, { agentId: agent.id });
  } catch (e: any) {
    log(`auto-quarantine enqueue failed for ${agent.id}: ${e?.message ?? e}`);
  }
}
