/**
 * Staged rollout for fleet updates.
 *
 * "Update all agents" is one click, and until this module existed that click
 * put a new build on every endpoint at once. If the build was bad there was no
 * undo — the channel that would push a fix IS the agent that just stopped
 * working, so a fleet-wide bad update is a fleet-wide loss of visibility that
 * has to be repaired by hand, host by host.
 *
 * A rollout dispatches the update in waves and puts a gate between them:
 *
 *   wave 0 (canary)  ── every member must come back HEALTHY ──▶ wave 1 ──▶ …
 *
 * HEALTHY means the agent upgraded AND checked back in at the target version.
 * "The agent reported the upgrade succeeded" is deliberately NOT the gate: an
 * agent can report success and then fail to start, and that is exactly the
 * failure this feature exists to catch, because it is the one that takes the
 * endpoint's monitoring with it. So there are two member states between
 * dispatch and health — `upgraded` (it said so) and `healthy` (it proved it).
 *
 * Failures are counted per wave. `failureThreshold` failures halt the rollout
 * and everything not yet dispatched is marked `skipped`, so the blast radius of
 * a bad build is one wave.
 *
 * The distinction that makes this survive contact with a real fleet: an agent
 * that took the update and broke is a FAILURE; an agent that never collected
 * the action at all (laptop shut, someone on leave) is UNREACHABLE. The build
 * is not implicated by a machine that was switched off, so unreachable settles
 * the wave without halting anything. Without that split the first person on
 * holiday stops your rollout, an operator learns to raise the threshold, and
 * the gate stops meaning anything.
 *
 * #StumpIndustriesLLC;)
 */

import { computeActionSignature } from "./activeResponse";
import {
  type AgentUpgradeRollout,
  type AgentUpgradeRolloutMember,
  type AgentRolloutMemberStatus,
} from "@shared/schema";

/** Storage surface the rollout engine needs. Narrow on purpose: the tick is
 *  testable against a plain in-memory object, no database. */
export interface RolloutStorageLike {
  listActiveAgentRollouts(): Promise<AgentUpgradeRollout[]>;
  getAgentRolloutMembers(rolloutId: string): Promise<AgentUpgradeRolloutMember[]>;
  updateAgentRolloutMember(id: string, patch: Record<string, unknown>): Promise<unknown>;
  updateAgentRollout(id: string, patch: Record<string, unknown>): Promise<unknown>;
  getAgentActionById(id: string): Promise<any | undefined>;
  getAgentById(id: string): Promise<any | undefined>;
  createAgentAction(action: any): Promise<any>;
  updateAgent(id: string, patch: Record<string, unknown>): Promise<any>;
  cancelPendingAgentActions(actionIds: string[]): Promise<number>;
}

export interface RolloutTickOptions {
  storage: RolloutStorageLike;
  now?: Date;
  log?: (msg: string, meta?: Record<string, unknown>) => void;
}

export interface RolloutTickResult {
  rolloutsSeen: number;
  membersSettled: number;
  wavesDispatched: number;
  actionsDispatched: number;
  rolloutsCompleted: number;
  rolloutsHalted: number;
  /** Members whose action/agent row could not be READ this tick (the query
   *  rejected). They are left exactly as they were — a read error is not a
   *  verdict on the member, let alone on the build. */
  memberReadsFailed: number;
}

const TERMINAL: ReadonlySet<string> = new Set(["healthy", "failed", "unreachable", "skipped"]);

/** True once a member's state will not change again without operator action. */
export function isTerminalMemberStatus(status: string): boolean {
  return TERMINAL.has(status);
}

/**
 * Decide what a member that is waiting on its upgrade action should become.
 *
 * Pure so the state machine — the part that decides whether a bad build halts a
 * fleet rollout — can be exercised directly, with no database and no clock.
 *
 * `action` is the agent_actions row the member is waiting on; `agent` is the
 * agents row (only consulted once the upgrade is reported done).
 */
export function nextMemberState(
  member: Pick<AgentUpgradeRolloutMember, "status" | "dispatchedAt" | "upgradedAt">,
  action: { status?: string; completedAt?: Date | string | null; result?: any } | undefined,
  agent: { agentVersion?: string | null; lastHeartbeatAt?: Date | string | null } | undefined,
  rollout: Pick<AgentUpgradeRollout, "targetVersion" | "healthGraceSecs">,
  now: Date,
): { status: AgentRolloutMemberStatus; detail?: string; upgradedAt?: Date } | null {
  if (member.status === "dispatched") {
    // The action row is the rollout's only evidence about a dispatched member.
    // Gone means someone deleted it out from under us; that is not success, and
    // silently treating it as one would let a rollout march past a wave it never
    // actually verified.
    if (!action) return { status: "failed", detail: "the upgrade action row is gone; nothing confirmed the upgrade ran" };
    if (action.status === "completed") {
      const at = action.completedAt ? new Date(action.completedAt) : now;
      return { status: "upgraded", upgradedAt: Number.isFinite(at.getTime()) ? at : now };
    }
    if (action.status === "failed") {
      const msg = typeof action.result?.message === "string" ? action.result.message.slice(0, 500) : "";
      return { status: "failed", detail: msg || "the agent reported the upgrade failed" };
    }
    if (action.status === "expired") {
      // Never collected. The endpoint was off or unreachable for the whole TTL —
      // the BUILD is not implicated, so this settles the wave without counting
      // against the failure threshold.
      return { status: "unreachable", detail: "the agent never collected the update before it expired" };
    }
    return null; // pending / sent — still in flight
  }

  if (member.status === "upgraded") {
    const upgradedAt = member.upgradedAt ? new Date(member.upgradedAt).getTime() : now.getTime();
    const hb = agent?.lastHeartbeatAt ? new Date(agent.lastHeartbeatAt).getTime() : 0;
    const version = agent?.agentVersion ?? null;
    // The gate. Both halves matter: the right version proves the update landed,
    // and a heartbeat AFTER the upgrade proves the thing that landed still runs.
    if (version === rollout.targetVersion && hb > upgradedAt) {
      return { status: "healthy" };
    }
    if (now.getTime() - upgradedAt > rollout.healthGraceSecs * 1000) {
      const why = version === rollout.targetVersion
        ? `reported ${rollout.targetVersion} but has not checked in since it upgraded`
        : `reported the upgrade done but is still on ${version ?? "an unknown version"}`;
      return { status: "failed", detail: why };
    }
    return null; // inside the grace window — give it time to come back
  }

  return null;
}

/**
 * Enqueue one wave's upgrade_agent actions.
 *
 * Goes through createAgentAction with a computeActionSignature signature — the
 * SAME signed, TTL-bounded, reason-carrying row a single manual update creates.
 * There is deliberately no second dispatch path a rollout could take: an agent
 * must not be able to tell a staged update from a manual one, or the staged one
 * is running code nobody else exercises.
 */
export async function dispatchWave(
  storage: RolloutStorageLike,
  rollout: AgentUpgradeRollout,
  members: AgentUpgradeRolloutMember[],
  now: Date,
  log: (msg: string, meta?: Record<string, unknown>) => void,
): Promise<number> {
  let dispatched = 0;
  for (const m of members) {
    try {
      const agent = await storage.getAgentById(m.agentId);
      if (!agent) {
        await storage.updateAgentRolloutMember(m.id, {
          status: "skipped", detail: "the agent record no longer exists", settledAt: now,
        });
        continue;
      }
      // An agent that is not active cannot collect an action at all
      // (authenticateAgent refuses anything but active/decommissioning), so
      // dispatching to it would just burn a wave slot waiting for a TTL.
      if (agent.status !== "active") {
        await storage.updateAgentRolloutMember(m.id, {
          status: "unreachable", detail: `the agent is ${agent.status}`, settledAt: now,
        });
        continue;
      }

      const createdAt = new Date(now);
      const signature = computeActionSignature({
        agentId: m.agentId,
        actionType: "upgrade_agent",
        params: {},
        createdAt,
        ttlSecs: rollout.actionTtlSecs,
      });
      const action = await storage.createAgentAction({
        tenantId: rollout.tenantId,
        agentId: m.agentId,
        actionType: "upgrade_agent",
        params: {},
        status: "pending",
        reason: rollout.reason,
        requestedBy: rollout.requestedBy ?? null,
        ttlSecs: rollout.actionTtlSecs,
        signature,
        createdAt,
      });
      await storage.updateAgentRolloutMember(m.id, {
        status: "dispatched",
        actionId: action.id,
        fromVersion: agent.agentVersion ?? null,
        dispatchedAt: createdAt,
        detail: null,
      });
      // Same nudge a manual update gives, so the agent polls promptly rather
      // than waiting out its heartbeat interval.
      await storage.updateAgent(m.agentId, { configUpdatedAt: createdAt }).catch(() => {});
      dispatched++;
    } catch (e: any) {
      log(`could not dispatch rollout member ${m.id}: ${e?.message ?? String(e)}`);
      await storage.updateAgentRolloutMember(m.id, {
        status: "failed", detail: `could not enqueue the update: ${e?.message ?? String(e)}`.slice(0, 500), settledAt: now,
      }).catch(() => {});
    }
  }
  return dispatched;
}

/** Mark every not-yet-dispatched member skipped. Used when a rollout halts. */
async function skipUndispatched(
  storage: RolloutStorageLike,
  members: AgentUpgradeRolloutMember[],
  detail: string,
  now: Date,
): Promise<void> {
  for (const m of members) {
    if (m.status !== "pending") continue;
    await storage.updateAgentRolloutMember(m.id, { status: "skipped", detail, settledAt: now }).catch(() => {});
  }
}

/**
 * Halt a rollout: stop dispatching, and cancel the updates that have gone out
 * but nobody has collected yet.
 *
 * Cancelling matters. Without it "Stop the rollout" only stops the waves that
 * had not started, while the current wave keeps landing on endpoints for the
 * rest of its TTL — which is precisely the moment an operator is trying to stop
 * a bad build. An action the agent already collected cannot be recalled and is
 * not claimed to be.
 */
export async function haltRollout(
  storage: RolloutStorageLike,
  rollout: AgentUpgradeRollout,
  haltReason: string,
  now: Date = new Date(),
): Promise<{ cancelled: number; skipped: number }> {
  const members = await storage.getAgentRolloutMembers(rollout.id);
  const inFlight = members
    .filter((m) => m.status === "dispatched" && m.actionId)
    .map((m) => m.actionId as string);
  const cancelled = inFlight.length ? await storage.cancelPendingAgentActions(inFlight) : 0;
  const skipped = members.filter((m) => m.status === "pending").length;
  await skipUndispatched(storage, members, "the rollout was halted before this wave went out", now);
  await storage.updateAgentRollout(rollout.id, {
    status: "halted",
    haltReason: haltReason.slice(0, 1000),
    completedAt: now,
    updatedAt: now,
  });
  return { cancelled, skipped };
}

/**
 * Advance every in-progress rollout by one step.
 *
 * Runs on the same ~60s sweep as action expiry. Everything it needs is in the
 * database, so a restart mid-rollout resumes exactly where it stopped rather
 * than losing a wave — a rollout that only exists in a running process is a
 * rollout that a deploy silently abandons half-applied.
 */
export async function rolloutTick(opts: RolloutTickOptions): Promise<RolloutTickResult> {
  const { storage } = opts;
  const now = opts.now ?? new Date();
  const log = opts.log ?? (() => {});
  const result: RolloutTickResult = {
    rolloutsSeen: 0, membersSettled: 0, wavesDispatched: 0,
    actionsDispatched: 0, rolloutsCompleted: 0, rolloutsHalted: 0,
    memberReadsFailed: 0,
  };

  const rollouts = await storage.listActiveAgentRollouts();
  for (const rollout of rollouts) {
    result.rolloutsSeen++;
    try {
      let members = await storage.getAgentRolloutMembers(rollout.id);

      // ── 1. Settle whatever moved since the last tick ─────────────────────
      for (const m of members) {
        if (isTerminalMemberStatus(m.status)) continue;
        // A read that ERRORS is not a row that is GONE. nextMemberState treats
        // an undefined action row as "deleted out from under us" and fails the
        // member — right for a row that is genuinely absent, but these reads
        // used to swallow a rejected query into that same undefined, so one
        // dropped connection or statement timeout during a canary wave failed
        // the canary, tripped the default threshold of 1, halted the fleet
        // rollout and cancelled its in-flight updates, with the build never
        // implicated. A member whose state could not be read is left exactly
        // as it is this tick, counted, logged, and read again next tick.
        let action: any;
        let agent: any;
        try {
          action = m.actionId ? await storage.getAgentActionById(m.actionId) : undefined;
          agent = m.status === "upgraded" ? await storage.getAgentById(m.agentId) : undefined;
        } catch (e: any) {
          result.memberReadsFailed++;
          log(`rollout ${rollout.id}: could not read member ${m.id} (${m.status}); leaving it as-is this tick: ${e?.message ?? String(e)}`,
            { rolloutId: rollout.id, memberId: m.id, agentId: m.agentId });
          continue;
        }
        const next = nextMemberState(m, action, agent, rollout, now);
        if (!next) continue;
        const patch: Record<string, unknown> = { status: next.status, detail: next.detail ?? null };
        if (next.upgradedAt) patch.upgradedAt = next.upgradedAt;
        if (isTerminalMemberStatus(next.status)) patch.settledAt = now;
        await storage.updateAgentRolloutMember(m.id, patch);
        // Keep the local copy in step so the wave decision below reads the
        // state we just wrote rather than the state we read a moment ago.
        (m as any).status = next.status;
        (m as any).detail = next.detail ?? null;
        if (next.upgradedAt) (m as any).upgradedAt = next.upgradedAt;
        result.membersSettled++;
      }

      // ── 2. Dispatch the canary if this rollout has not started ───────────
      if (rollout.currentWave < 0) {
        const wave0 = members.filter((m) => m.wave === 0 && m.status === "pending");
        const n = await dispatchWave(storage, rollout, wave0, now, log);
        await storage.updateAgentRollout(rollout.id, { currentWave: 0, updatedAt: now });
        (rollout as any).currentWave = 0;
        result.wavesDispatched++;
        result.actionsDispatched += n;
        log(`rollout ${rollout.id}: canary dispatched to ${n} agent(s) of ${wave0.length}`);
        continue; // give the canary a tick to answer
      }

      // ── 3. Is the current wave settled? ──────────────────────────────────
      const wave = members.filter((m) => m.wave === rollout.currentWave);
      if (wave.some((m) => !isTerminalMemberStatus(m.status))) continue; // still running

      const failed = wave.filter((m) => m.status === "failed");
      if (failed.length >= rollout.failureThreshold) {
        const why = `wave ${rollout.currentWave}: ${failed.length} of ${wave.length} agent(s) failed to come back healthy `
          + `(threshold ${rollout.failureThreshold}) — ${failed[0]?.detail ?? "no detail"}`;
        await haltRollout(storage, rollout, why, now);
        result.rolloutsHalted++;
        log(`rollout ${rollout.id} HALTED — ${why}`);
        continue;
      }

      // ── 4. Release the next wave, or finish ──────────────────────────────
      const nextWave = rollout.currentWave + 1;
      const nextMembers = members.filter((m) => m.wave === nextWave && m.status === "pending");
      if (nextMembers.length === 0 && !members.some((m) => m.wave === nextWave)) {
        await storage.updateAgentRollout(rollout.id, { status: "completed", completedAt: now, updatedAt: now });
        result.rolloutsCompleted++;
        const healthy = members.filter((m) => m.status === "healthy").length;
        log(`rollout ${rollout.id} completed: ${healthy}/${members.length} healthy on ${rollout.targetVersion}`);
        continue;
      }
      const n = await dispatchWave(storage, rollout, nextMembers, now, log);
      await storage.updateAgentRollout(rollout.id, { currentWave: nextWave, updatedAt: now });
      result.wavesDispatched++;
      result.actionsDispatched += n;
      log(`rollout ${rollout.id}: wave ${nextWave} dispatched to ${n} agent(s)`);
    } catch (e: any) {
      // One bad rollout must never stop the others from advancing.
      log(`rollout ${rollout.id} tick failed: ${e?.message ?? String(e)}`);
    }
  }

  return result;
}
