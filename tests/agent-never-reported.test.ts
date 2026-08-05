/**
 * Regression: an agent that was enrolled and never started was invisible to the
 * watcher whose whole job is spotting a silent agent.
 *
 * DEFECT (server/agentHealth.ts, computeDesiredStatus):
 *
 *     const lastHb = agent?.lastHeartbeatAt ? new Date(agent.lastHeartbeatAt).getTime() : null;
 *     if (!lastHb) return "unknown"; // never heartbeated since the SLA was added
 *
 * and in the sweep, `if (desired === "unknown") continue;`. `lastHeartbeatAt` is
 * NULL until the FIRST heartbeat ever arrives, so an agent whose installer failed,
 * whose service never started, or whose egress is blocked returned "unknown"
 * forever and was skipped every cycle. It never went stale, never alerted, and
 * the fleet view kept listing it as an active agent.
 *
 * Measured against the real sweep, four active agents on one tenant:
 *
 *     web01-agent   lastHeartbeatAt=set   enrolled 30d ago  -> stale     (alerted)
 *     dc01-agent    lastHeartbeatAt=NULL  enrolled 30d ago  -> unknown   (SILENT)
 *     new-agent     lastHeartbeatAt=NULL  enrolled  0d ago  -> unknown
 *     app01-agent   lastHeartbeatAt=set   enrolled 30d ago  -> healthy
 *
 *     alerts raised: 1  — only web01. dc01, a domain controller with no agent
 *     running at all for a month, produced nothing.
 *
 * This is the same shape as the log-source blind spot fixed in 2.780.0: the
 * monitor keyed on "last activity" and so could not see something that had never
 * been active. The original rationale — rows predating the SLA column — is real,
 * but `createdAt` separates the two cases: a legacy row was reporting before and
 * will heartbeat again within one interval, whereas a failed install is old and
 * has never reported at all.
 *
 * FIX: clock a null `lastHeartbeatAt` from `createdAt`. Past the grace window →
 * `never_reported`, with its own alert title and body (an onboarding failure has
 * a different remedy from a live outage). Inside the window → `unknown`, so a
 * genuinely new agent stays quiet. Recovery now also fires when a never-reported
 * agent finally checks in, and auto-quarantine is skipped for one that has never
 * been reachable.
 *
 * Verified after the fix, same four agents: dc01 raises
 * "Agent never reported: dc01-agent on dc01", new-agent stays quiet, and web01 /
 * app01 are unchanged.
 *
 * Run:
 *   npx tsx tests/agent-never-reported.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import {
  sweepAgentHealth, computeDesiredStatus, resolveHealthPolicy,
  DEFAULT_HEALTH_POLICY, NEVER_REPORTED_GRACE_SECS,
} from "../server/agentHealth";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, "..", p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

const DAY = 86400_000;
const now = new Date("2026-08-05T12:00:00Z");
const P = DEFAULT_HEALTH_POLICY;

// ── 1. Source invariants ────────────────────────────────────────────────────
{
  const ah = strip(read("server/agentHealth.ts"));
  ok(!/if \(!lastHb\) return "unknown";/.test(ah),
    "a null lastHeartbeatAt is no longer an unconditional 'unknown' that the sweep skips");
  ok(/const enrolled = agent\?\.createdAt/.test(ah),
    "…it falls back to createdAt as the clock");
  ok(/return now\.getTime\(\) - enrolled > graceMs \? "never_reported" : "unknown";/.test(ah),
    "…past the grace window it becomes never_reported, inside it stays quiet");
  ok(/export const NEVER_REPORTED_GRACE_SECS/.test(ah),
    "the grace window is a named constant, not a magic number");
  ok(/"never_reported"/.test(ah) && /Agent never reported: \$\{agent\.name\}/.test(ah),
    "a never-reported agent gets its OWN alert title — a different failure with a different remedy");
  ok(/prevAlerted === "never_reported"/.test(ah),
    "recovery fires when a never-reported agent finally checks in");
  ok(/desired !== "stale" && desired !== "never_reported"/.test(ah),
    "auto-quarantine is skipped for an agent that has never been reachable");
  ok(/HealthStatus = "healthy" \| "degraded" \| "stale" \| "never_reported" \| "unknown"/.test(ah),
    "the new state is part of the declared status union");
}

// ── 2. computeDesiredStatus ─────────────────────────────────────────────────
{
  const agent = (o: any) => ({ status: "active", tenantId: "t1", ...o });

  ok(computeDesiredStatus(agent({ lastHeartbeatAt: null, createdAt: new Date(+now - 30 * DAY) }), P, now) === "never_reported",
    "an agent enrolled 30 days ago that never heartbeated is never_reported (it was invisible)");
  ok(computeDesiredStatus(agent({ lastHeartbeatAt: null, createdAt: new Date(+now - 2 * 60_000) }), P, now) === "unknown",
    "an agent enrolled 2 minutes ago stays quiet — a slow install must not page");
  ok(computeDesiredStatus(agent({ lastHeartbeatAt: null, createdAt: new Date(+now - (NEVER_REPORTED_GRACE_SECS - 30) * 1000) }), P, now) === "unknown",
    "…still quiet just inside the grace window");
  ok(computeDesiredStatus(agent({ lastHeartbeatAt: null, createdAt: new Date(+now - (NEVER_REPORTED_GRACE_SECS + 30) * 1000) }), P, now) === "never_reported",
    "…and called out just outside it");

  // The states that already worked must be untouched.
  ok(computeDesiredStatus(agent({ lastHeartbeatAt: new Date(+now - 2 * 3600_000), createdAt: new Date(+now - 30 * DAY) }), P, now) === "stale",
    "an agent that WAS reporting and went silent is still stale");
  ok(computeDesiredStatus(agent({ lastHeartbeatAt: new Date(+now - 30_000), lastHealth: { derivedStatus: "healthy" } }), P, now) === "healthy",
    "a heartbeating agent is still healthy");
  ok(computeDesiredStatus(agent({ lastHeartbeatAt: new Date(+now - 30_000), lastHealth: { derivedStatus: "degraded" } }), P, now) === "degraded",
    "a degraded agent is still degraded");

  // Degenerate rows must not become alerts.
  ok(computeDesiredStatus(agent({ lastHeartbeatAt: null, createdAt: null }), P, now) === "unknown",
    "an agent with no enrolment timestamp yields no opinion, not a false alert");
  ok(computeDesiredStatus(agent({ lastHeartbeatAt: null, createdAt: "not-a-date" }), P, now) === "unknown",
    "…nor does an unparseable one");

  // The grace floor holds even if a tenant sets a very short heartbeat SLA.
  const tight = resolveHealthPolicy({ staleAfterSecs: 60 } as any);
  ok(computeDesiredStatus(agent({ lastHeartbeatAt: null, createdAt: new Date(+now - 5 * 60_000) }), tight, now) === "unknown",
    "a 60s heartbeat SLA does not shorten the never-reported grace below its floor");
}

// ── 3. The real sweep over the measured fleet ───────────────────────────────
async function main() {
  const AGENTS: any[] = [
    { id: "a1", name: "web01-agent", hostname: "web01", tenantId: "t1", status: "active",
      createdAt: new Date(+now - 30 * DAY), lastHeartbeatAt: new Date(+now - 2 * 3600_000),
      healthStatus: "healthy", lastHealth: { derivedStatus: "healthy", alertedState: "healthy" } },
    { id: "a2", name: "dc01-agent", hostname: "dc01", tenantId: "t1", status: "active",
      createdAt: new Date(+now - 30 * DAY), lastHeartbeatAt: null,
      healthStatus: "unknown", lastHealth: null },
    { id: "a3", name: "new-agent", hostname: "newbox", tenantId: "t1", status: "active",
      createdAt: new Date(+now - 2 * 60_000), lastHeartbeatAt: null,
      healthStatus: "unknown", lastHealth: null },
    { id: "a4", name: "app01-agent", hostname: "app01", tenantId: "t1", status: "active",
      createdAt: new Date(+now - 30 * DAY), lastHeartbeatAt: new Date(+now - 30_000),
      healthStatus: "healthy", lastHealth: { derivedStatus: "healthy", alertedState: "healthy" } },
    // Revoked agents must never nag, whatever their heartbeat state.
    { id: "a5", name: "decommissioned", hostname: "old01", tenantId: "t1", status: "revoked",
      createdAt: new Date(+now - 90 * DAY), lastHeartbeatAt: null, healthStatus: "unknown", lastHealth: null },
  ];

  const raised: any[] = [];
  const storage: any = {
    listAllAgents: async () => AGENTS,
    getAgentHealthPolicy: async () => undefined,
    updateAgent: async (id: string, u: any) => { const a = AGENTS.find((x) => x.id === id); Object.assign(a, u); return a; },
    createAlert: async (a: any) => { raised.push(a); return a; },
    getAgentActivity: async () => [],
    createAgentAction: async (a: any) => a,
  };

  const r = await sweepAgentHealth({ storage, now });
  const titleFor = (n: string) => raised.find((a) => String(a.title).includes(n));

  ok(titleFor("dc01-agent") !== undefined,
    "the never-started DC agent raises an alert — it produced NOTHING before the fix");
  ok(/^Agent never reported:/.test(titleFor("dc01-agent")?.title ?? ""),
    "…titled as an onboarding failure, not conflated with a live outage");
  ok(/onboarding failure, not a live outage/.test(titleFor("dc01-agent")?.description ?? ""),
    "…and the body says so, naming installer / service / egress as the causes to check");
  ok(titleFor("dc01-agent")?.severity === "high", "…at high severity — the endpoint is entirely unmonitored");

  ok(titleFor("web01-agent") !== undefined && /^Agent silent:/.test(titleFor("web01-agent")?.title ?? ""),
    "the genuinely-stale agent still alerts, unchanged");
  ok(titleFor("new-agent") === undefined, "a 2-minute-old agent raises nothing");
  ok(titleFor("app01-agent") === undefined, "a healthy heartbeating agent raises nothing");
  ok(titleFor("decommissioned") === undefined, "a REVOKED agent never nags, even with no heartbeat ever");
  ok(raised.length === 2, `exactly 2 alerts were raised, not one more (got ${raised.length})`);
  ok(AGENTS[1].healthStatus === "never_reported", "the DC agent's persisted health status reflects the finding");

  // Debounce: a permanently-dead install must be alerted ONCE, not every cycle.
  const before = raised.length;
  await sweepAgentHealth({ storage, now: new Date(+now + 60_000) });
  ok(raised.length === before, "a second sweep raises no duplicate — the transition debounce holds for the new state");

  // Recovery: when the install is fixed and it finally checks in.
  AGENTS[1].lastHeartbeatAt = new Date(+now + 120_000);
  AGENTS[1].lastHealth = { ...(AGENTS[1].lastHealth || {}), derivedStatus: "healthy" };
  await sweepAgentHealth({ storage, now: new Date(+now + 130_000) });
  const rec = raised.find((a) => /^Agent recovered:/.test(String(a.title)) && String(a.title).includes("dc01-agent"));
  ok(rec !== undefined, "once it finally heartbeats, a recovery alert fires");
  ok(!/never_reported/.test(rec?.description ?? ""),
    "…and reads 'never reported', not the raw enum value");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
