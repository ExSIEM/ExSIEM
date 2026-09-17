/**
 * Containment for the AI investigator: a run can be stopped mid-flight.
 *
 * BEFORE: `aiAgentIdentity` gave the agent an identity, per-action capabilities
 * and signed provenance — but nothing could STOP one. A grant expired on its own
 * 10-minute schedule and nothing could shorten that, so an investigation that
 * started behaving wrongly (a plan steered by attacker-authored text, a
 * compromised principal, a model rollout that changed how it reasons) ran to
 * completion with its capabilities intact. "Can we revoke it instantly?" is a
 * core requirement of the identity model, and it was the one still missing.
 *
 * AFTER (server/aiAgentRevocation.ts), three scopes:
 *   run        — kill one plan mid-flight, touching nobody else's work
 *   principal  — every run belonging to a user, for a suspect account
 *   agent_type — the whole investigator, for a bad rollout or a new injection class
 *
 * `authorizeAgentAction()` is the SINGLE entry point the execution loop calls
 * before every state-changing action, deciding revocation and capability together
 * so the two cannot drift apart. Because the loop consults it per step, a revoke
 * lands BETWEEN actions of a running plan.
 *
 * Measured against a real database:
 *
 *   baseline                          runA -> ALLOWED   runB -> ALLOWED
 *   revoke RUN runA (no refresh)      runA -> REFUSED   runB -> ALLOWED
 *   clear it                          runA -> ALLOWED   runB -> ALLOWED
 *   revoke PRINCIPAL analyst-2        runA -> ALLOWED   runB -> REFUSED
 *   revoke AGENT TYPE                 runA -> REFUSED   runB -> REFUSED
 *
 *   another node revoked runB; before refresh -> still ALLOWED
 *                                after refresh -> REFUSED
 *
 *   before any successful load  -> REFUSED: "revocation list unavailable — failing closed"
 *
 * The cross-node line is the honest one: a revoke issued HERE bites immediately
 * (write-through), one issued ELSEWHERE within a refresh interval. Bounded, not
 * instant — and stated rather than glossed, because an in-memory-only registry
 * would have been silently per-process.
 *
 * Run:
 *   npx tsx tests/ai-agent-revocation.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { sql } from "drizzle-orm";
import { db } from "../server/db";
import { newAgentRun, AI_AGENT_TYPE } from "../server/aiAgentIdentity";
import {
  ensureRevocationTable, refreshRevocations, revokeAgent, clearRevocation,
  listRevocations, authorizeAgentAction, isRevoked, revocationCacheAge,
  __setRevocationsForTests, __resetRevocationsForTests, REFRESH_INTERVAL_MS,
} from "../server/aiAgentRevocation";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, "..", p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
const stripLines = (s: string) => s.replace(/(^|[^:])\/\/[^\n]*/g, "$1");

const P = (userId: string) => ({ userId, role: "admin", tenantId: "t1" });

// ── 1. Source: one entry point, wired per-process, fail-closed ──────────────
{
  const ag = strip(read("server/agenticAI.ts"));
  const rev = strip(read("server/aiAgentRevocation.ts"));
  const idx = strip(read("server/index.ts"));
  const rt = stripLines(readRouteSource());

  ok(/authorizeAgentAction\(context\.agentRun, step\.action\)/.test(ag),
    "the execution loop authorises through the single entry point");
  ok(!/checkCapability\(context\.agentRun/.test(ag),
    "…and no longer calls the capability check directly, so revocation cannot be forgotten");
  ok(/export function authorizeAgentAction\(/.test(rev)
     && /const rev = isRevoked\(identity\);/.test(rev),
    "authorizeAgentAction decides revocation AND capability together");
  ok(rev.indexOf("const rev = isRevoked(identity)") < rev.indexOf("return checkCapability(identity, action, now)"),
    "…checking revocation FIRST, so a revoked run is refused as revoked, not as unpermitted");

  // Per-process, not leader-gated — every worker enforces on its own requests.
  ok(/startRevocationRefresh\(\)/.test(idx) && !/onBecomeLeader\(\(\) =>\s*\n?\s*ensureRevocationTable/.test(idx),
    "the revocation mirror is refreshed PER PROCESS, not only on the leader");
  ok(/agent actions stay halted until it recovers/.test(read("server/index.ts")),
    "…and a failed table init leaves the agent halted rather than unguarded");

  ok(/if \(!everLoaded\) \{/.test(rev) && /failing closed/.test(rev),
    "an unread revocation list fails CLOSED on the agent-type stop");
  ok(/revoked\.set\(key\(row\.scope, row\.value\), row\);/.test(rev),
    "a local revoke writes through to the mirror, so it bites on the very next action");

  // The API is admin-only and demands a reason.
  ok(/app\.post\("\/api\/ai-agent\/revocations", apiLimiter, isAuthenticated, requireAdmin/.test(rt),
    "revoking is admin-only");
  ok(/containment must be explainable after the fact/.test(rt),
    "…and requires a reason");
  ok(/ai_agent_revoked/.test(rt) && /scope === "agent_type" \? "critical" : "high"/.test(rt),
    "…audited, with the fleet-wide stop at critical severity");
}

// ── 2. Scope resolution, against the mirror only ────────────────────────────
{
  const runA = newAgentRun(P("analyst-1"), ["isolate_host"]);
  const runB = newAgentRun(P("analyst-2"), ["isolate_host"]);

  __setRevocationsForTests([]);
  ok(authorizeAgentAction(runA, "isolate_host").allowed === true, "baseline: an ungranted run is allowed");

  __setRevocationsForTests([{ scope: "run", value: runA.runId, reason: "steered plan" }]);
  ok(authorizeAgentAction(runA, "isolate_host").allowed === false, "a run-scoped revoke stops that run");
  ok(authorizeAgentAction(runB, "isolate_host").allowed === true, "…and leaves every other run alone");
  ok(/agent revoked \(run\): steered plan/.test((authorizeAgentAction(runA, "isolate_host") as any).reason),
    "…reporting the scope and the operator's reason");

  __setRevocationsForTests([{ scope: "principal", value: "analyst-2", reason: "account compromised" }]);
  ok(authorizeAgentAction(runB, "isolate_host").allowed === false, "a principal-scoped revoke stops that user's runs");
  ok(authorizeAgentAction(runA, "isolate_host").allowed === true, "…and not another user's");

  __setRevocationsForTests([{ scope: "agent_type", value: AI_AGENT_TYPE, reason: "bad model rollout" }]);
  ok(authorizeAgentAction(runA, "isolate_host").allowed === false
     && authorizeAgentAction(runB, "isolate_host").allowed === false,
    "the agent-type stop halts every run");
  ok(isRevoked(runA).scope === "agent_type",
    "…and reports the BROADEST scope, so a fleet-wide halt is not mistaken for one run being singled out");

  // Case-insensitivity — an operator pasting a run id in a different case still hits.
  __setRevocationsForTests([{ scope: "run", value: runA.runId.toUpperCase(), reason: "case test" }]);
  ok(authorizeAgentAction(runA, "isolate_host").allowed === false,
    "a revocation matches regardless of the case the operator typed");

  // Revocation beats capability: the reason must say revoked, not "not granted".
  __setRevocationsForTests([{ scope: "run", value: runA.runId, reason: "contained" }]);
  const d = authorizeAgentAction(runA, "block_ip"); // never granted to runA either
  ok(!d.allowed && /revoked/.test(d.reason),
    "a revoked run reports REVOKED even for a capability it never held — containment, not a permissions error");
}

// ── 3. Fail-closed before the first successful read ─────────────────────────
{
  const run = newAgentRun(P("analyst-1"), ["isolate_host"]);
  __resetRevocationsForTests();
  const c = revocationCacheAge();
  ok(c.loaded === false && c.ageMs === null,
    "an unloaded mirror reports ageMs null — distinguishable from a serialisation artefact");
  const d = authorizeAgentAction(run, "isolate_host");
  ok(d.allowed === false && /failing closed/.test((d as any).reason),
    "being unable to verify the emergency stop is OFF is not a reason to keep driving");
  ok(isRevoked(null).revoked === true, "a missing identity is refused");
}

// ── 4. Against the real database ────────────────────────────────────────────
async function main() {
  await ensureRevocationTable();
  await db.execute(sql`DELETE FROM ai_agent_revocations WHERE reason LIKE 'TEST-%'`);
  await refreshRevocations();

  const runA = newAgentRun(P("t-analyst-1"), ["isolate_host"]);
  const runB = newAgentRun(P("t-analyst-2"), ["isolate_host"]);
  const can = (r: any) => authorizeAgentAction(r, "isolate_host").allowed;

  ok(can(runA) && can(runB), "both probe runs start authorised");

  // Write-through: effective with no refresh at all.
  const r1 = await revokeAgent({ scope: "run", value: runA.runId, reason: "TEST-steered", revokedBy: "soc-lead" });
  ok(can(runA) === false, "a revoke issued on THIS node bites immediately — no refresh needed");
  ok(can(runB) === true, "…and does not touch another run");
  ok((await listRevocations("t1")).some((x) => x.id === r1.id), "the revocation is listed");

  // clearRevocation is tenant-scoped since the cross-tenant IDOR fix: the
  // test's revocations are platform-wide (tenant_id NULL), so a tenant-scoped
  // caller must NOT be able to clear them, a caller with no scope at all fails
  // closed, and only a superadmin succeeds.
  ok((await clearRevocation(r1.id, {} as any)) === false, "clearing with no tenant scope fails closed");
  ok((await clearRevocation(r1.id, { tenantId: "t1" })) === false, "a tenant-scoped caller cannot clear a platform-wide revocation");
  ok(can(runA) === false, "…and the revocation still bites after the refused attempts");
  ok((await clearRevocation(r1.id, { isSuperAdmin: true })) === true, "clearing an active revocation succeeds");
  ok(can(runA) === true, "…and restores authority");
  ok((await clearRevocation(r1.id, { isSuperAdmin: true })) === false, "clearing it twice reports it was not active");

  // Cross-replica convergence: simulate another node by writing straight to the
  // table, bypassing this process's write-through.
  await db.execute(sql`INSERT INTO ai_agent_revocations (scope, value, reason) VALUES ('run', ${runB.runId}, 'TEST-other-node')`);
  ok(can(runB) === true,
    "a revoke issued on ANOTHER node is not yet visible here — the convergence window is real, not glossed");
  await refreshRevocations();
  ok(can(runB) === false, "…and takes effect after one refresh");
  ok(REFRESH_INTERVAL_MS <= 30_000, "…which is bounded to a short interval");

  // Expiry: a time-boxed revocation lifts itself.
  await db.execute(sql`DELETE FROM ai_agent_revocations WHERE reason LIKE 'TEST-%'`);
  await refreshRevocations();
  await db.execute(sql`
    INSERT INTO ai_agent_revocations (scope, value, reason, expires_at)
    VALUES ('run', ${runA.runId}, 'TEST-expired', NOW() - INTERVAL '1 minute')
  `);
  await refreshRevocations();
  ok(can(runA) === true, "an EXPIRED revocation does not keep an agent contained forever");

  // A cleared row is likewise gone after a refresh.
  const r2 = await revokeAgent({ scope: "run", value: runA.runId, reason: "TEST-clear-then-refresh" });
  await clearRevocation(r2.id, { isSuperAdmin: true });
  await refreshRevocations();
  ok(can(runA) === true, "a cleared revocation stays cleared across a refresh");

  // Bad input is refused rather than silently creating a useless row.
  let threw = false;
  try { await revokeAgent({ scope: "nonsense" as any, value: "x", reason: "TEST-bad" }); } catch { threw = true; }
  ok(threw, "an unknown scope is rejected");
  threw = false;
  try { await revokeAgent({ scope: "run", value: "   ", reason: "TEST-bad" }); } catch { threw = true; }
  ok(threw, "an empty value is rejected");

  await db.execute(sql`DELETE FROM ai_agent_revocations WHERE reason LIKE 'TEST-%'`);
  await refreshRevocations();

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
