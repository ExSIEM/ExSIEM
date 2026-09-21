/**
 * Staged rollout for fleet updates.
 *
 * The defect this feature exists to prevent is not subtle: "Update all agents"
 * put a new build on every endpoint at once, and if the build was bad the fleet
 * lost its monitoring with no way to push a fix — the channel that would carry
 * one IS the agent that stopped working.
 *
 * So the gate is about the GATE. It boots the real rolloutTick against an
 * in-memory fleet and drives whole rollouts through it, because every mistake
 * worth catching here is a state-machine mistake that source text cannot show:
 *
 *  - a wave released before the previous one was verified,
 *  - "the agent reported success" accepted as proof the build works, when the
 *    failure mode that matters is an agent that installs and then will not
 *    start (it reports success from the process that is about to die),
 *  - a halt that leaves the rest of the fleet queued anyway,
 *  - a machine that was simply switched off counted as a build failure, which
 *    would halt every rollout in any fleet containing one laptop.
 *
 * Run:
 *   npx tsx tests/agent-staged-rollout.test.ts
 */
process.env.SESSION_SECRET ||= "agent-rollout-gate-0123456789abcdef";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import {
  planRolloutWaves,
  AGENT_ROLLOUT_MEMBER_STATUSES,
  AGENT_ROLLOUT_TERMINAL_MEMBER_STATUSES,
} from "../shared/schema";
import {
  rolloutTick, haltRollout, nextMemberState, isTerminalMemberStatus,
  MAX_DISPATCH_ATTEMPTS, dispatchAttemptsOf, dispatchRetryDetail,
} from "../server/agentRollout";
import { verifyActionSignature } from "../server/activeResponse";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const routes = readRouteSource();
const indexTs = readFileSync(join(ROOT, "server", "index.ts"), "utf8");

const TARGET = "9.9.9";

// ───────────────────────────────────────────────────────────── fake fleet
let seq = 0;
const uid = (p: string) => `${p}-${++seq}`;

class Fleet {
  agents = new Map<string, any>();
  actions = new Map<string, any>();
  rollouts = new Map<string, any>();
  members = new Map<string, any>();
  configBumps = new Map<string, number>();

  addAgent(id: string, version = "1.0.0", status = "active") {
    this.agents.set(id, { id, name: id, tenantId: "t1", agentVersion: version, status, lastHeartbeatAt: null });
    return id;
  }

  startRollout(agentIds: string[], opts: Partial<any> = {}) {
    const r = {
      id: uid("rollout"), tenantId: "t1", targetVersion: TARGET, reason: "gate",
      requestedBy: "u1", canarySize: 2, waveSize: 3, failureThreshold: 1,
      healthGraceSecs: 900, actionTtlSecs: 3600, currentWave: -1, status: "in_progress",
      haltReason: null, ...opts,
    };
    const plan = planRolloutWaves(agentIds, { canarySize: r.canarySize, waveSize: r.waveSize });
    r.totalWaves = plan.length ? plan[plan.length - 1].wave + 1 : 0;
    this.rollouts.set(r.id, r);
    for (const p of plan) {
      const m = { id: uid("m"), rolloutId: r.id, tenantId: "t1", agentId: p.agentId, wave: p.wave,
                  status: "pending", actionId: null, fromVersion: null, detail: null,
                  dispatchedAt: null, upgradedAt: null, settledAt: null };
      this.members.set(m.id, m);
    }
    return r;
  }

  membersOf(rolloutId: string) {
    return Array.from(this.members.values()).filter((m) => m.rolloutId === rolloutId);
  }
  wave(rolloutId: string, w: number) {
    return this.membersOf(rolloutId).filter((m) => m.wave === w);
  }
  statuses(rolloutId: string, w?: number) {
    const ms = w === undefined ? this.membersOf(rolloutId) : this.wave(rolloutId, w);
    return ms.map((m) => m.status).sort();
  }

  /** The endpoint reports the upgrade done — but says nothing about whether the
   *  new build actually runs. That is the whole point of the second gate. */
  reportUpgraded(agentId: string, at = new Date()) {
    for (const a of this.actions.values()) {
      if (a.agentId === agentId && a.status === "pending") {
        a.status = "completed"; a.completedAt = at; a.result = { message: "upgraded" };
      }
    }
  }
  reportFailed(agentId: string, message = "checksum mismatch") {
    for (const a of this.actions.values()) {
      if (a.agentId === agentId && a.status === "pending") { a.status = "failed"; a.result = { message }; }
    }
  }
  expireAction(agentId: string) {
    for (const a of this.actions.values()) {
      if (a.agentId === agentId && a.status === "pending") a.status = "expired";
    }
  }
  /** The agent comes back alive at a version. THIS is the proof. */
  checkIn(agentId: string, version: string, at = new Date()) {
    const a = this.agents.get(agentId);
    if (!a) return; // a fixture must report red, not throw, when the engine under test produced no such agent
    a.agentVersion = version; a.lastHeartbeatAt = at;
  }

  // ── RolloutStorageLike ────────────────────────────────────────────────
  async listActiveAgentRollouts() { return Array.from(this.rollouts.values()).filter((r) => r.status === "in_progress"); }
  async getAgentRolloutMembers(id: string) { return this.membersOf(id); }
  async updateAgentRolloutMember(id: string, patch: any) { Object.assign(this.members.get(id), patch); }
  async updateAgentRollout(id: string, patch: any) { Object.assign(this.rollouts.get(id), patch); }
  async getAgentActionById(id: string) { return this.actions.get(id); }
  async getAgentById(id: string) { return this.agents.get(id); }
  async createAgentAction(a: any) { const row = { ...a, id: uid("act") }; this.actions.set(row.id, row); return row; }
  async updateAgent(id: string, patch: any) {
    if (patch.configUpdatedAt) this.configBumps.set(id, (this.configBumps.get(id) ?? 0) + 1);
    Object.assign(this.agents.get(id), patch); return this.agents.get(id);
  }
  async cancelPendingAgentActions(ids: string[]) {
    let n = 0;
    for (const id of ids) {
      const a = this.actions.get(id);
      if (a && (a.status === "pending" || a.status === "sent")) { a.status = "expired"; n++; }
    }
    return n;
  }
}

const tick = (f: Fleet, now?: Date) => rolloutTick({ storage: f as any, now, log: () => {} });

// ───────────────────────── 1. the wave plan
console.log("\n1. the wave plan: a canary, then the rest in chunks");
{
  const ids = Array.from({ length: 10 }, (_, i) => `a${i}`);
  const plan = planRolloutWaves(ids, { canarySize: 2, waveSize: 3 });
  ok(plan.length === 10, "every target lands in exactly one wave");
  ok(plan.filter((p) => p.wave === 0).length === 2, "wave 0 is the canary and is canarySize hosts");
  ok(plan.filter((p) => p.wave === 1).length === 3, "wave 1 is waveSize hosts");
  ok(plan.filter((p) => p.wave === 2).length === 3 && plan.filter((p) => p.wave === 3).length === 2,
    "the remainder is chunked, last wave short");
  ok(plan.every((p, i) => i === 0 || p.wave >= plan[i - 1].wave),
    "the plan preserves the caller's order — the operator chooses what they can afford to break");

  // A single-host fleet must still produce ONE wave, not zero and not a canary
  // it never leaves: an all-canary rollout that never completes is a rollout
  // that silently never finishes.
  const one = planRolloutWaves(["solo"], { canarySize: 3, waveSize: 25 });
  ok(one.length === 1 && one[0].wave === 0, "a one-agent fleet is one canary wave");

  ok(planRolloutWaves(ids, { canarySize: 0, waveSize: 0 }).every((p) => Number.isInteger(p.wave) && p.wave >= 0),
    "degenerate sizes never produce a NaN or negative wave");
  ok(AGENT_ROLLOUT_TERMINAL_MEMBER_STATUSES.every((s) => (AGENT_ROLLOUT_MEMBER_STATUSES as readonly string[]).includes(s)),
    "every terminal status is a real member status");
}

// ───────────────────────── 2. the gate holds
console.log("\n2. the next wave waits for the canary to come back HEALTHY");
{
  const f = new Fleet();
  const ids = ["a", "b", "c", "d", "e"];
  ids.forEach((i) => f.addAgent(i));
  const r = f.startRollout(ids, { canarySize: 2, waveSize: 3 });

  await tick(f);
  ok(f.statuses(r.id, 0).join() === "dispatched,dispatched", "the canary is dispatched on the first tick");
  ok(f.statuses(r.id, 1).join() === "pending,pending,pending", "wave 1 is untouched");
  ok(f.actions.size === 2, "exactly two upgrade actions exist — the canary, and nothing else");

  // The endpoint says it worked. That is NOT enough.
  f.reportUpgraded("a"); f.reportUpgraded("b");
  await tick(f);
  ok(f.statuses(r.id, 0).join() === "upgraded,upgraded", "'the agent said it worked' is its own state, not health");
  await tick(f);
  ok(f.statuses(r.id, 1).join() === "pending,pending,pending",
    "THE GATE: wave 1 is still held while the canary has only REPORTED success");

  // Now they actually come back, at the target version.
  const later = new Date(Date.now() + 60_000);
  f.checkIn("a", TARGET, later); f.checkIn("b", TARGET, later);
  await tick(f, later);
  ok(f.statuses(r.id, 0).join() === "healthy,healthy", "checking back in at the target version is health");
  await tick(f, later);
  ok(f.statuses(r.id, 1).join() === "dispatched,dispatched,dispatched", "and only then does wave 1 go out");
  ok(f.rollouts.get(r.id).currentWave === 1, "the rollout records which wave it is on");

  f.wave(r.id, 1).forEach((m) => { f.reportUpgraded(m.agentId); });
  await tick(f, later);
  const later2 = new Date(later.getTime() + 60_000);
  f.wave(r.id, 1).forEach((m) => f.checkIn(m.agentId, TARGET, later2));
  await tick(f, later2);
  await tick(f, later2);
  ok(f.rollouts.get(r.id).status === "completed", "a rollout whose last wave is healthy completes");
  ok(f.membersOf(r.id).every((m) => m.status === "healthy"), "with every member healthy");
}

// ───────────────────────── 3. a bad build stops at the canary
console.log("\n3. a build that installs and will not start halts the rollout");
{
  const f = new Fleet();
  const ids = ["a", "b", "c", "d", "e", "f", "g"];
  ids.forEach((i) => f.addAgent(i));
  const r = f.startRollout(ids, { canarySize: 2, waveSize: 3, healthGraceSecs: 600 });

  await tick(f);
  // Both canaries report success and then never speak again — the exact shape
  // of "it installed and the new binary crashes on boot".
  f.reportUpgraded("a"); f.reportUpgraded("b");
  await tick(f);
  ok(f.statuses(r.id, 0).join() === "upgraded,upgraded", "both canaries reported success");

  const inGrace = new Date(Date.now() + 300_000);
  await tick(f, inGrace);
  ok(f.statuses(r.id, 0).join() === "upgraded,upgraded", "inside the grace window they are given time to come back");
  ok(f.rollouts.get(r.id).status === "in_progress", "and the rollout is not halted prematurely");

  const pastGrace = new Date(Date.now() + 700_000);
  await tick(f, pastGrace);
  ok(f.statuses(r.id, 0).join() === "failed,failed",
    "past the grace window, 'reported success and never came back' is a FAILURE");
  ok(f.membersOf(r.id).some((m) => /has not checked in|still on/.test(m.detail ?? "")),
    "and the record says why, not just that it failed");

  await tick(f, pastGrace);
  const rr = f.rollouts.get(r.id);
  ok(rr.status === "halted", "THE POINT: the rollout halts instead of releasing the next wave");
  ok(/wave 0/.test(rr.haltReason ?? "") && /threshold/.test(rr.haltReason ?? ""),
    "the halt reason names the wave and the threshold that tripped");
  ok(f.statuses(r.id, 1).every((s) => s === "skipped") && f.statuses(r.id, 2).every((s) => s === "skipped"),
    "every undispatched agent is skipped — the blast radius is one wave");
  ok(f.actions.size === 2, "and the other five endpoints were never sent the bad build");

  await tick(f, new Date(pastGrace.getTime() + 1e6));
  ok(f.rollouts.get(r.id).status === "halted" && f.actions.size === 2,
    "a halted rollout stays halted — later ticks do not resume it");
}

// ───────────────────────── 4. a reported failure halts it too
console.log("\n4. an agent that reports the upgrade failed counts as a failure");
{
  const f = new Fleet();
  ["a", "b", "c", "d"].forEach((i) => f.addAgent(i));
  const r = f.startRollout(["a", "b", "c", "d"], { canarySize: 2, waveSize: 2 });
  await tick(f);
  f.reportFailed("a", "manifest signature did not verify");
  const t2 = new Date(Date.now() + 60_000);
  f.reportUpgraded("b"); f.checkIn("b", TARGET, t2);
  await tick(f, t2); await tick(f, t2);
  ok(f.rollouts.get(r.id).status === "halted", "one reported failure at threshold 1 halts the rollout");
  ok(f.membersOf(r.id).some((m) => (m.detail ?? "").includes("manifest signature did not verify")),
    "the agent's own message is kept — an operator needs to know WHAT failed");
}

// ───────────────────────── 5. an offline laptop is not a bad build
console.log("\n5. a machine that was switched off does not halt the fleet");
{
  const f = new Fleet();
  ["a", "b", "c", "d"].forEach((i) => f.addAgent(i));
  const r = f.startRollout(["a", "b", "c", "d"], { canarySize: 2, waveSize: 2, failureThreshold: 1 });
  await tick(f);
  const t2 = new Date(Date.now() + 60_000);
  f.reportUpgraded("a"); f.checkIn("a", TARGET, t2);
  f.expireAction("b"); // never collected it: shut lid, on leave
  await tick(f, t2);
  ok(f.wave(r.id, 0).find((m) => m.agentId === "b")?.status === "unreachable",
    "never collecting the update is 'unreachable', a state of its own");
  ok(f.wave(r.id, 0).find((m) => m.agentId === "b")?.status !== "failed",
    "it is NOT a failure — the build is not implicated by a machine that was off");
  await tick(f, t2);
  ok(f.rollouts.get(r.id).status === "in_progress" && f.statuses(r.id, 1).every((s) => s === "dispatched"),
    "so the rollout continues; without this split one person on leave stops every rollout");
}

// ───────────────────────── 6. the threshold is a threshold
console.log("\n6. failureThreshold above 1 tolerates that many failures");
{
  const f = new Fleet();
  const ids = ["a", "b", "c", "d", "e", "f"];
  ids.forEach((i) => f.addAgent(i));
  const r = f.startRollout(ids, { canarySize: 3, waveSize: 3, failureThreshold: 2 });
  await tick(f);
  const t2 = new Date(Date.now() + 60_000);
  f.reportFailed("a"); f.reportUpgraded("b"); f.checkIn("b", TARGET, t2); f.reportUpgraded("c"); f.checkIn("c", TARGET, t2);
  await tick(f, t2); await tick(f, t2);
  ok(f.rollouts.get(r.id).status === "in_progress", "one failure under a threshold of two does not halt");
  ok(f.statuses(r.id, 1).every((s) => s === "dispatched"), "and the next wave is released");

  const f2 = new Fleet();
  ids.forEach((i) => f2.addAgent(i));
  const r2 = f2.startRollout(ids, { canarySize: 3, waveSize: 3, failureThreshold: 2 });
  await tick(f2);
  const u2 = new Date(Date.now() + 60_000);
  f2.reportFailed("a"); f2.reportFailed("b"); f2.reportUpgraded("c"); f2.checkIn("c", TARGET, u2);
  await tick(f2, u2); await tick(f2, u2);
  ok(f2.rollouts.get(r2.id).status === "halted", "two failures at a threshold of two halts");
}

// ───────────────────────── 7. halting reaches what is already in flight
console.log("\n7. halting cancels the updates nobody has collected yet");
{
  const f = new Fleet();
  const ids = ["a", "b", "c", "d", "e"];
  ids.forEach((i) => f.addAgent(i));
  const r = f.startRollout(ids, { canarySize: 2, waveSize: 3 });
  await tick(f);
  const before = Array.from(f.actions.values()).filter((a) => a.status === "pending").length;
  ok(before === 2, "two updates are in flight");

  const outcome = await haltRollout(f as any, f.rollouts.get(r.id) as any, "operator stopped it");
  ok(outcome.cancelled === 2,
    "an operator halt EXPIRES the updates the endpoints have not collected — otherwise 'stop' does not stop the wave that is landing");
  ok(Array.from(f.actions.values()).every((a) => a.status === "expired"), "and nothing is left pending");
  ok(outcome.skipped === 3 && f.statuses(r.id, 1).every((s) => s === "skipped"), "the undispatched agents are skipped");
  ok(f.rollouts.get(r.id).status === "halted" && /operator stopped it/.test(f.rollouts.get(r.id).haltReason),
    "the rollout is halted and says who stopped it");

  // A completed upgrade cannot be recalled and must not be reported as though
  // it were — the endpoint already has the build.
  const f2 = new Fleet();
  ["x", "y"].forEach((i) => f2.addAgent(i));
  const r2 = f2.startRollout(["x", "y"], { canarySize: 2, waveSize: 2 });
  await tick(f2);
  f2.reportUpgraded("x");
  const out2 = await haltRollout(f2 as any, f2.rollouts.get(r2.id) as any, "stop");
  ok(out2.cancelled === 1, "only the uncollected update is cancelled; the one already applied is not claimed back");
}

// ───────────────────────── 8. dispatch uses the ordinary signed action path
console.log("\n8. a staged update is indistinguishable from a manual one on the wire");
{
  const f = new Fleet();
  f.addAgent("a");
  const r = f.startRollout(["a"], { canarySize: 1, waveSize: 1, actionTtlSecs: 1800 });
  await tick(f);
  const act = Array.from(f.actions.values())[0];
  ok(act.actionType === "upgrade_agent", "it enqueues the same upgrade_agent verb");
  ok(act.reason === "gate" && act.requestedBy === "u1", "carrying the rollout's audit reason and requester");
  ok(act.ttlSecs === 1800, "and the rollout's TTL");
  ok(verifyActionSignature({
    agentId: act.agentId, actionType: act.actionType, params: act.params,
    createdAt: act.createdAt, ttlSecs: act.ttlSecs,
  }, act.signature), "the action carries a VALID HMAC — an agent must not be able to tell a staged update from a manual one");
  ok((f.configBumps.get("a") ?? 0) >= 1, "and the agent is nudged to poll, as a manual update does");

  ok(Object.keys(act.params ?? {}).length === 0, "with no parameters — the rollout cannot smuggle anything to the endpoint");
}

// ───────────────────────── 9. members that cannot be dispatched to
console.log("\n9. an agent that cannot receive the update settles instead of stalling the wave");
{
  const f = new Fleet();
  f.addAgent("live");
  f.addAgent("revoked", "1.0.0", "revoked");
  const r = f.startRollout(["live", "revoked"], { canarySize: 2, waveSize: 2 });
  await tick(f);
  const rev = f.membersOf(r.id).find((m) => m.agentId === "revoked");
  ok(rev.status === "unreachable" && /revoked/.test(rev.detail ?? ""),
    "a revoked agent cannot collect an action at all, so it settles as unreachable rather than holding the wave for a full TTL");
  ok(f.actions.size === 1, "and no action is created for it");
  ok(!f.membersOf(r.id).some((m) => m.status === "failed"), "it is not counted as a build failure");
}

// ───────────────────────── 10. the state machine's own invariants
console.log("\n10. the health decision, directly");
{
  const now = new Date("2026-01-01T12:00:00Z");
  const up = new Date("2026-01-01T11:50:00Z");
  const rollout = { targetVersion: TARGET, healthGraceSecs: 900 } as any;
  const m = { status: "upgraded", dispatchedAt: null, upgradedAt: up } as any;

  ok(nextMemberState(m, undefined, { agentVersion: TARGET, lastHeartbeatAt: new Date("2026-01-01T11:55:00Z") }, rollout, now)?.status === "healthy",
    "target version + a heartbeat after the upgrade is healthy");
  ok(nextMemberState(m, undefined, { agentVersion: TARGET, lastHeartbeatAt: new Date("2026-01-01T11:00:00Z") }, rollout, now) === null,
    "a heartbeat from BEFORE the upgrade proves nothing — that is the old process, still inside the grace window");
  ok(nextMemberState(m, undefined, { agentVersion: "1.0.0", lastHeartbeatAt: new Date("2026-01-01T11:59:00Z") }, rollout, now) === null,
    "alive but still on the old version is not healthy either");

  const late = new Date("2026-01-01T12:10:00Z");
  ok(nextMemberState(m, undefined, { agentVersion: "1.0.0", lastHeartbeatAt: late }, rollout, late)?.status === "failed",
    "past the grace window, alive on the OLD version is a failure — the update did not take");
  ok(nextMemberState(m, undefined, undefined, rollout, late)?.status === "failed",
    "and an agent with nothing to report at all is a failure, not a pass");

  const d = { status: "dispatched", dispatchedAt: now, upgradedAt: null } as any;
  ok(nextMemberState(d, undefined, undefined, rollout, now)?.status === "failed",
    "a dispatched member whose action row vanished is a failure — never silently a success");
  ok(nextMemberState(d, { status: "pending" }, undefined, rollout, now) === null, "a pending action leaves it in flight");
  ok(nextMemberState(d, { status: "sent" }, undefined, rollout, now) === null, "so does a sent one");

  ok(["healthy", "failed", "unreachable", "skipped"].every(isTerminalMemberStatus),
    "the four settled states are terminal");
  ok(!["pending", "dispatched", "upgraded"].some(isTerminalMemberStatus),
    "and the three in-flight ones are not — a wave must never settle on one of them");
}

// ───────────────────────── 11. wired in
console.log("\n11. the rollout actually runs on this server");
{
  ok(/rolloutTick\(/.test(indexTs), "the tick is called from server/index.ts, not merely exported");
  ok(/import \{ rolloutTick \} from "\.\/agentRollout"/.test(indexTs), "and imported from the engine");
  ok(/app\.post\("\/api\/agents\/rollouts"/.test(routes), "POST /api/agents/rollouts exists");
  ok(/app\.post\("\/api\/agents\/rollouts\/:id\/halt"/.test(routes), "so does the halt route");

  // Registration ORDER is load-bearing: Express matches in order, so a
  // /api/agents/rollouts registered after /api/agents/:id would be swallowed by
  // it and every rollout call would 404 with a perfectly correct-looking route
  // sitting in the file.
  const rolloutAt = routes.indexOf('app.post("/api/agents/rollouts"');
  const wildcardAt = routes.indexOf('app.get("/api/agents/:id"');
  ok(rolloutAt > 0 && wildcardAt > 0 && rolloutAt < wildcardAt,
    "and the rollout routes are registered BEFORE /api/agents/:id, or Express would swallow them");

  const create = routes.slice(rolloutAt, rolloutAt + 6000);
  ok(/requireAdmin/.test(create) && /isAuthenticated/.test(create), "creating a rollout needs an authenticated admin");
  ok(/listActiveAgentRollouts/.test(create) && /409/.test(create),
    "a second concurrent rollout is refused — two rollouts gating on overlapping agents means neither gate means anything");
  ok(/reason/.test(create) && /min 3 chars/.test(create), "and it needs a recorded reason, like every other privileged action");
}

// ───────────────────────── 12. a database hiccup is not a failed member
console.log("\n12. a read that ERRORS is not a row that is GONE");
{
  // The tick's only evidence about a member is what it reads. A query that
  // REJECTS (dropped connection, statement timeout) says nothing about the row;
  // the old tick swallowed it into `undefined`, which nextMemberState correctly
  // reads as "the action row was deleted" — so one hiccup during a canary wave
  // failed both canaries, tripped the default threshold of 1, halted the fleet
  // rollout and cancelled its in-flight updates.
  class FlakyFleet extends Fleet {
    failActionReads = false;
    failAgentReads = false;
    async getAgentActionById(id: string) {
      if (this.failActionReads) throw new Error("connection terminated unexpectedly");
      return super.getAgentActionById(id);
    }
    async getAgentById(id: string) {
      if (this.failAgentReads) throw new Error("canceling statement due to statement timeout");
      return super.getAgentById(id);
    }
  }
  const f = new FlakyFleet();
  const ids = ["a", "b", "c", "d", "e"];
  ids.forEach((i) => f.addAgent(i));
  const r = f.startRollout(ids, { canarySize: 2, waveSize: 3, failureThreshold: 1 });
  await tick(f);
  ok(f.statuses(r.id, 0).join() === "dispatched,dispatched", "the canary is out");

  // The database blinks for one tick while both canaries are in flight.
  f.failActionReads = true;
  const t1 = new Date(Date.now() + 30_000);
  const res = await tick(f, t1);
  ok(f.statuses(r.id, 0).join() === "dispatched,dispatched",
    "THE POINT: a member whose action row could not be READ stays exactly as it was — a rejected query is not 'the row is gone'");
  ok(f.rollouts.get(r.id).status === "in_progress", "so one database hiccup does not halt the fleet rollout");
  ok(Array.from(f.actions.values()).every((a) => a.status === "pending"), "and the in-flight updates are not cancelled");
  ok(res.memberReadsFailed === 2 && res.membersSettled === 0,
    "the tick counts the reads it could not make and settles nothing on them");
  ok(f.statuses(r.id, 1).join() === "pending,pending,pending", "wave 1 is still held — nothing was verified either way");

  // The database comes back; the same rollout carries on as if nothing happened.
  f.failActionReads = false;
  f.reportUpgraded("a", t1); f.reportUpgraded("b", t1);
  const t2 = new Date(t1.getTime() + 60_000);
  f.checkIn("a", TARGET, t2); f.checkIn("b", TARGET, t2);
  await tick(f, t2); // dispatched -> upgraded
  await tick(f, t2); // upgraded -> healthy, wave 1 released
  ok(f.statuses(r.id, 0).join() === "healthy,healthy" && f.statuses(r.id, 1).join() === "dispatched,dispatched,dispatched",
    "once the reads work again the rollout proceeds normally");

  // Same for the health read: an UPGRADED member past its grace window whose
  // agents row could not be read is not "still on an unknown version".
  const g = new FlakyFleet();
  ["x", "y"].forEach((i) => g.addAgent(i));
  const r2 = g.startRollout(["x", "y"], { canarySize: 2, waveSize: 2, healthGraceSecs: 60 });
  await tick(g);
  const u1 = new Date(Date.now() + 10_000);
  g.reportUpgraded("x", u1); g.reportUpgraded("y", u1);
  await tick(g, u1);
  ok(g.statuses(r2.id, 0).join() === "upgraded,upgraded", "both canaries reported the upgrade");
  g.failAgentReads = true;
  const pastGrace = new Date(u1.getTime() + 120_000);
  const res2 = await tick(g, pastGrace);
  ok(g.statuses(r2.id, 0).join() === "upgraded,upgraded" && g.rollouts.get(r2.id).status === "in_progress",
    "past the grace window, an agents row that could not be READ is not a failed health check");
  ok(res2.memberReadsFailed === 2, "and those reads are counted too");
  g.failAgentReads = false;
  g.checkIn("x", TARGET, pastGrace); g.checkIn("y", TARGET, pastGrace);
  await tick(g, pastGrace); await tick(g, pastGrace);
  ok(g.rollouts.get(r2.id).status === "completed", "and it completes once the reads work and the agents have checked in");
}

// ───────────────────────── 13. a database hiccup at DISPATCH is not a failed member either
console.log("\n13. a dispatch that THROWS is retried, not counted against the build");
{
  // The write-side twin of section 12. Section 12's fix left a member alone
  // when its state could not be READ; dispatch had no equivalent because
  // nothing re-dispatched a pending member of the current wave, so a thrown
  // createAgentAction or getAgentById during the canary's enqueue marked the
  // member failed on the spot — tripping the default threshold of 1 and
  // halting the fleet rollout over a query that never reached an agent.
  class DispatchFlakyFleet extends Fleet {
    /** One-shot errors thrown from createAgentAction, consumed one per call in
     *  call order, whichever agent is being enqueued; empty = succeed. */
    createErrors: string[] = [];
    /** Agents whose enqueue throws EVERY time — the persistent case. */
    brokenAgents = new Set<string>();
    createCalls = 0;
    lastError = "";
    /** Same for getAgentById, but ONLY from dispatch (the settle loop never
     *  reads a pending member's agent, so this cannot be confused with §12). */
    agentReadErrors: string[] = [];
    /** Throw from the member write that records a successful dispatch, once. */
    failNextDispatchedWrite = false;
    async createAgentAction(a: any) {
      this.createCalls++;
      const err = this.brokenAgents.has(a.agentId) ? `enqueue rejected #${this.createCalls}` : this.createErrors.shift();
      if (err) { this.lastError = err; throw new Error(err); }
      return super.createAgentAction(a);
    }
    async getAgentById(id: string) {
      const err = this.agentReadErrors.shift();
      if (err) throw new Error(err);
      return super.getAgentById(id);
    }
    async updateAgentRolloutMember(id: string, patch: any) {
      if (this.failNextDispatchedWrite && patch.status === "dispatched") {
        this.failNextDispatchedWrite = false;
        throw new Error("connection reset while recording the dispatch");
      }
      return super.updateAgentRolloutMember(id, patch);
    }
  }
  const liveActions = (f: Fleet) => Array.from(f.actions.values()).filter((a) => a.status === "pending" || a.status === "sent");

  // ── (a) throws once, then succeeds: the rollout proceeds ──────────────────
  {
    const f = new DispatchFlakyFleet();
    const ids = ["a", "b", "c", "d", "e"];
    ids.forEach((i) => f.addAgent(i));
    const r = f.startRollout(ids, { canarySize: 2, waveSize: 3, failureThreshold: 1 });
    f.createErrors = ["connection terminated unexpectedly"]; // the FIRST enqueue of the canary
    const t0 = new Date();
    const res0 = await tick(f, t0);
    const deferred = f.wave(r.id, 0).find((m) => m.status === "pending");
    ok(f.statuses(r.id, 0).join() === "dispatched,pending",
      "THE POINT: a member whose enqueue threw stays PENDING — it is not failed, and the build is not implicated");
    ok(Boolean(deferred) && /attempt 1 of \d+/.test(deferred?.detail ?? "") && /connection terminated/.test(deferred?.detail ?? ""),
      "its detail records the attempt count and the error, so an operator can see what is being retried and why");
    ok(deferred ? dispatchAttemptsOf(deferred) === 1 : false, "and the attempt count is read back from that same record");
    ok(res0.dispatchesDeferred === 1 && res0.actionsDispatched === 1, "the tick counts the deferral");
    ok(f.rollouts.get(r.id).status === "in_progress", "so one database hiccup at dispatch does not halt the fleet rollout");
    ok(f.statuses(r.id, 1).join() === "pending,pending,pending", "wave 1 is still held");

    // The other canary comes back healthy first; the wave must NOT be judged
    // on it alone while its sibling is still pending a retry.
    const okOne = f.wave(r.id, 0).find((m) => m.status === "dispatched")!.agentId;
    const t1 = new Date(t0.getTime() + 60_000);
    f.reportUpgraded(okOne, t1); f.checkIn(okOne, TARGET, new Date(t1.getTime() + 1000));
    // The database is still down for this tick (the retry throws again).
    f.createErrors = ["connection terminated unexpectedly"];
    const res1 = await tick(f, t1);
    ok(f.statuses(r.id, 0).join() === "pending,upgraded",
      `a wave with a member still pending its retries is not settled (${f.statuses(r.id, 0).join()})`);
    ok(res1.dispatchesRetried === 1 && res1.dispatchesDeferred === 1 && dispatchAttemptsOf(f.wave(r.id, 0).find((m) => m.status === "pending")!) === 2,
      "the retry is attempted on the next tick, and a second throw is a second recorded attempt");
    ok(f.rollouts.get(r.id).status === "in_progress" && f.statuses(r.id, 1).join() === "pending,pending,pending",
      "and neither a halt nor the next wave happens while the retry is outstanding");

    // The database comes back: the pending member is dispatched on the next tick.
    const t2 = new Date(t1.getTime() + 60_000);
    const res2 = await tick(f, t2);
    ok(f.statuses(r.id, 0).join() === "dispatched,healthy",
      "once the enqueue succeeds the member is dispatched like any other, and its healthy sibling was settled meanwhile");
    ok(res2.dispatchesRetried === 1 && res2.actionsDispatched === 1 && f.createCalls === 4,
      "via the ordinary dispatch path — the same signed action row, one more createAgentAction call");
    ok(f.wave(r.id, 0).find((m) => m.status === "dispatched")?.detail === null,
      "and the retry record is cleared from a member that has gone out");
    ok(liveActions(f).length === 1 && f.actions.size === 2,
      "exactly one live action exists for it — the failed attempts created nothing");

    // Looked up by status rather than asserted-non-null: on an engine that
    // failed the member, this must report red, not throw.
    const late = f.wave(r.id, 0).find((m) => m.status === "dispatched")?.agentId ?? deferred?.agentId ?? "";
    const t3 = new Date(t2.getTime() + 60_000);
    const t3b = new Date(t3.getTime() + 1000);
    f.reportUpgraded(late, t3); f.checkIn(late, TARGET, t3b);
    await tick(f, t3b); await tick(f, t3b);
    ok(f.statuses(r.id, 0).join() === "healthy,healthy" && f.statuses(r.id, 1).join() === "dispatched,dispatched,dispatched",
      "and the rollout proceeds to wave 1 with both canaries healthy");
  }

  // ── (a') the same for a thrown agent READ at dispatch ─────────────────────
  {
    const f = new DispatchFlakyFleet();
    ["a", "b"].forEach((i) => f.addAgent(i));
    const r = f.startRollout(["a", "b"], { canarySize: 2, waveSize: 2, failureThreshold: 1 });
    f.agentReadErrors = ["canceling statement due to statement timeout"];
    await tick(f);
    ok(f.statuses(r.id, 0).join() === "dispatched,pending" && !f.membersOf(r.id).some((m) => m.status === "failed"),
      "a thrown getAgentById at dispatch is deferred the same way, not failed");
    await tick(f, new Date(Date.now() + 60_000));
    ok(f.statuses(r.id, 0).join() === "dispatched,dispatched" && f.actions.size === 2,
      "and the member is dispatched once the read works");
  }

  // ── (b) throws every time: the member fails after the bound, threshold applies ─
  {
    const f = new DispatchFlakyFleet();
    const ids = ["a", "b", "c", "d"];
    ids.forEach((i) => f.addAgent(i));
    const r = f.startRollout(ids, { canarySize: 2, waveSize: 2, failureThreshold: 1 });
    f.brokenAgents.add("b"); // b's enqueue never succeeds; a's is fine
    let t = new Date();
    await tick(f, t);
    const victim = f.wave(r.id, 0).find((m) => m.agentId === "b")!;
    ok(victim.status === "pending" && dispatchAttemptsOf(victim) === 1 && f.statuses(r.id, 0).join() === "dispatched,pending",
      "the persistently broken enqueue is deferred on its first attempt like any other");
    t = new Date(t.getTime() + 60_000);
    f.reportUpgraded("a", t); f.checkIn("a", TARGET, new Date(t.getTime() + 1000));
    // Ticks 2 … MAX-1 keep retrying and keep the member pending.
    for (let attempt = 2; attempt < MAX_DISPATCH_ATTEMPTS; attempt++) {
      t = new Date(t.getTime() + 60_000);
      await tick(f, t);
      ok(victim.status === "pending" && dispatchAttemptsOf(victim) === attempt,
        `attempt ${attempt} of ${MAX_DISPATCH_ATTEMPTS}: still pending, still counted`);
      ok(f.rollouts.get(r.id).status === "in_progress", `…and the rollout is not judged on it (attempt ${attempt})`);
    }
    // The bounding tick.
    t = new Date(t.getTime() + 60_000);
    await tick(f, t);
    ok(victim.status === "failed", `after ${MAX_DISPATCH_ATTEMPTS} attempts the member fails for real — a retry loop is not an excuse to never decide`);
    ok(new RegExp(`after ${MAX_DISPATCH_ATTEMPTS} attempt`).test(victim.detail ?? "") && f.lastError !== "" && (victim.detail ?? "").includes(f.lastError),
      `carrying the LAST error (${f.lastError}), so the record says what was still wrong when it gave up`);
    ok(victim.settledAt instanceof Date, "and it is settled");
    // Judged on this tick or the next; either way the threshold of 1 halts.
    await tick(f, t);
    const rr = f.rollouts.get(r.id);
    ok(rr.status === "halted" && /threshold 1/.test(rr.haltReason ?? "") && /could not enqueue/.test(rr.haltReason ?? ""),
      "and it then counts toward the failure threshold: at threshold 1 the rollout halts, naming the enqueue failure");
    ok(f.statuses(r.id, 1).every((s) => s === "skipped"), "with the undispatched wave skipped, as for any halt");
    ok(f.actions.size === 1, "and the broken member's attempts created no action at all — nothing reached the agent");

    // The same fleet at threshold 2 tolerates it — proving the bound feeds the
    // threshold rather than halting unconditionally.
    const g = new DispatchFlakyFleet();
    ids.forEach((i) => g.addAgent(i));
    const r2 = g.startRollout(ids, { canarySize: 2, waveSize: 2, failureThreshold: 2 });
    g.brokenAgents.add("b");
    let u = new Date();
    await tick(g, u);
    u = new Date(u.getTime() + 60_000);
    g.reportUpgraded("a", u); g.checkIn("a", TARGET, new Date(u.getTime() + 1000));
    for (let i = 0; i <= MAX_DISPATCH_ATTEMPTS; i++) { u = new Date(u.getTime() + 60_000); await tick(g, u); }
    ok(g.wave(r2.id, 0).find((m) => m.agentId === "b")?.status === "failed" && g.rollouts.get(r2.id).status === "in_progress"
      && g.statuses(r2.id, 1).every((s) => s === "dispatched"),
      "one exhausted dispatch under a threshold of two does not halt — the next wave goes out");
  }

  // ── (c) the enqueue succeeded but recording it failed: no duplicate update ─
  {
    const f = new DispatchFlakyFleet();
    f.addAgent("a");
    const r = f.startRollout(["a"], { canarySize: 1, waveSize: 1 });
    f.failNextDispatchedWrite = true;
    await tick(f);
    ok(f.statuses(r.id, 0).join() === "pending", "a member whose dispatch record could not be written stays pending for a retry");
    ok(liveActions(f).length === 0 && f.actions.size === 1,
      "and the update that DID go out is recalled, so the retry cannot send the agent a second one");
    await tick(f, new Date(Date.now() + 60_000));
    ok(f.statuses(r.id, 0).join() === "dispatched" && liveActions(f).length === 1,
      "the retry dispatches it, leaving exactly one live update for the agent");
  }

  // ── (d) the counter itself ────────────────────────────────────────────────
  {
    ok(MAX_DISPATCH_ATTEMPTS >= 2, "the bound allows at least one retry, or it is not a retry path");
    ok(dispatchAttemptsOf({ status: "pending", detail: null }) === 0, "a never-dispatched member has used no attempts");
    ok(dispatchAttemptsOf({ status: "pending", detail: dispatchRetryDetail(2, "x") }) === 2, "the retry detail round-trips its attempt count");
    ok(dispatchAttemptsOf({ status: "failed", detail: dispatchRetryDetail(2, "x") }) === 0
      && dispatchAttemptsOf({ status: "dispatched", detail: dispatchRetryDetail(2, "x") }) === 0,
      "but only from a member that is still pending — once it has moved on the detail is not a counter");
    ok(dispatchAttemptsOf({ status: "pending", detail: "the agent is revoked" }) === 0,
      "and an unrelated detail is not mistaken for one");
    ok(dispatchRetryDetail(1, "e".repeat(2000)).length <= 500 && dispatchAttemptsOf({ status: "pending", detail: dispatchRetryDetail(1, "e".repeat(2000)) }) === 1,
      "a long error is truncated to the column without losing the count");
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} agent staged rollout: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
