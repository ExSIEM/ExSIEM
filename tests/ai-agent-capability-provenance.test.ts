/**
 * The AI investigator's authority is now per-action, bounded and recorded.
 *
 * BEFORE: `agenticAI.investigate()` runs an LLM planner over a ~22-action
 * catalogue, four of which change the world — block_ip, isolate_host,
 * create_ticket, run_playbook. The entire authorization boundary for all four was
 * one flag:
 *
 *     if (action.sideEffect && !context.allowResponseActions) { …propose only… }
 *
 * set once per request as `req.body.allowResponseActions === true && role >= admin`.
 * That is AMBIENT authority: an admin who opted in so the agent could open a
 * ticket had, in the same breath, authorised it to isolate a host — off a plan
 * produced by a model that can be steered by attacker-authored text pasted into
 * the query. The guard itself was fail-closed and correct; what it lacked was
 * granularity, and any record of who granted what to which run.
 *
 * AFTER (server/aiAgentIdentity.ts):
 *   IDENTITY      every run gets an instance identity — run id, agent type +
 *                 version, the model that actually produced the plan, the
 *                 accountable principal, and an expiry.
 *   AUTHORIZATION capabilities are granted PER ACTION, bounded by the caller's
 *                 role, and die with the run. The legacy `allowResponseActions`
 *                 flag grants nothing on its own.
 *   PROVENANCE    every side-effecting attempt — permitted AND refused — is bound
 *                 to a signed record naming run, principal, grant and a HASH of
 *                 the parameters.
 *
 * Measured with the real decision functions:
 *
 *   admin grants ONLY create_ticket
 *     block_ip      -> refused    isolate_host -> refused
 *     create_ticket -> ALLOWED    run_playbook -> refused
 *
 *   legacy allowResponseActions:true, no list
 *     granted: []   (all four refused, and the caller is TOLD why)
 *
 *   analyst asks for everything
 *     granted: ["create_ticket"]; the other three refused "requires role admin"
 *
 * SCOPE, stated honestly: the provenance HMAC uses the SERVER's secret, not a key
 * held by the agent. It makes the record tamper-evident and binds action → run →
 * principal → grant. It does NOT attest the model runtime — anything executing in
 * this process could produce the same signature. That limit is written into the
 * module header rather than left for a reader to discover.
 *
 * Run:
 *   npx tsx tests/ai-agent-capability-provenance.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import {
  resolveGrantedCapabilities, newAgentRun, checkCapability,
  buildActionProvenance, verifyActionProvenance, computePolicyHash,
  uncoveredSideEffectActions, SIDE_EFFECT_CAPABILITIES, RUN_TTL_SECS,
  AI_AGENT_TYPE,
} from "../server/aiAgentIdentity";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, "..", p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
// routes.ts carries stray `/*` inside string and regex literals (SSE payloads,
// regex sources), so the naive block-comment strip above mis-pairs and can delete
// real code — the security-regression gate documents the same trap. Strip line
// comments only for that file.
const stripLines = (s: string) => s.replace(/(^|[^:])\/\/[^\n]*/g, "$1");

const P = (role: string) => ({ userId: "u1", role, tenantId: "t1" });

// ── 1. The capability vocabulary matches the catalogue ──────────────────────
{
  const agentic = read("server/agenticAI.ts");
  ok(uncoveredSideEffectActions(agentic).length === 0,
    `every sideEffect:true action in the catalogue is covered by the capability model ` +
    `(uncovered: ${JSON.stringify(uncoveredSideEffectActions(agentic))})`);
  // The four we know about really are declared side-effecting.
  for (const cap of SIDE_EFFECT_CAPABILITIES) {
    ok(new RegExp(`name: "${cap}"`).test(agentic), `"${cap}" is a real action in the catalogue`);
  }
}

// ── 2. Source: the ambient boolean is no longer the authority ───────────────
{
  const ag = strip(read("server/agenticAI.ts"));
  const rt = stripLines(readRouteSource());

  ok(!/if \(action\.sideEffect && !context\.allowResponseActions\)/.test(ag),
    "the single ambient allowResponseActions gate is gone from the execution loop");
  // Pin the INVARIANT, not the callee: the loop now goes through
  // authorizeAgentAction, which decides revocation AND capability together (see
  // tests/ai-agent-revocation.test.ts). Either way the check is per action,
  // against this run's grant.
  ok(/(checkCapability|authorizeAgentAction)\(context\.agentRun, step\.action\)/.test(ag),
    "…replaced by a per-action authorization check against this run's grant");
  ok(/\{ allowed: false as const, reason: "no capability grant for this run" \}/.test(ag),
    "…failing closed when a run carries no grant at all");
  ok(/context\.recordProvenance\(buildActionProvenance\(/.test(ag),
    "every side-effecting attempt builds a signed provenance record");
  ok(/decision\.allowed \? "allowed" : "refused"/.test(ag),
    "…recorded whether it was permitted or refused");
  // 2026-10-09: bound only when the model DID produce the plan — a keyword-
  // fallback plan binds no model, so provenance never credits one with
  // actions it did not choose.
  ok(/context\.agentRun\.modelId = plannerSource === "model" \? \(modelUsed \?\? null\) : null/.test(ag),
    "the model that produced the plan is bound into the run identity — and none when the keyword fallback planned");

  // (AC-02 added the API key's scopes as a third argument.)
  ok(/resolveGrantedCapabilities\(req\.body, req\.user\?\.role[,)]/.test(rt)
     && /newAgentRun\(/.test(rt),
    "the route resolves an explicit grant and mints a run identity");
  ok(/ai_agent_action_refused/.test(rt) && /ai_agent_action_executed/.test(rt),
    "both outcomes reach the security audit trail as distinct event types");
  ok(/severity: p\.decision === "allowed" \? "medium" : "high"/.test(rt),
    "a REFUSED destructive action is the higher-severity audit record — it is the steering signal");
}

// ── 3. The headline property: a ticket grant is not an isolation grant ──────
{
  const { granted } = resolveGrantedCapabilities({ grantedActions: ["create_ticket"] }, "admin");
  const run = newAgentRun(P("admin"), granted);
  ok(checkCapability(run, "create_ticket").allowed === true,
    "an admin who grants create_ticket can open a ticket");
  for (const cap of ["block_ip", "isolate_host", "run_playbook"] as const) {
    const d = checkCapability(run, cap);
    ok(d.allowed === false, `…and CANNOT ${cap} — one flag used to authorise all four at once`);
    ok(!d.allowed && /was not granted to this run/.test(d.reason), `…with a reason naming the missing grant (${cap})`);
  }
}

// ── 4. The legacy ambient flag grants nothing, and says so ──────────────────
{
  const res = resolveGrantedCapabilities({ allowResponseActions: true }, "admin");
  ok(res.granted.length === 0, "allowResponseActions:true alone grants NOTHING");
  ok(res.refused.length === SIDE_EFFECT_CAPABILITIES.length,
    "…and every action it used to cover is reported as refused, so the caller is not silently broken");
  ok(res.refused.every((r) => /list them in grantedActions/.test(r.reason)),
    "…with a reason telling the caller how to migrate");
  const run = newAgentRun(P("admin"), res.granted);
  for (const cap of SIDE_EFFECT_CAPABILITIES) {
    ok(checkCapability(run, cap).allowed === false, `…and ${cap} is genuinely refused at execution time`);
  }
  // superadmin gets no special ambient pass either.
  ok(resolveGrantedCapabilities({ allowResponseActions: true }, "superadmin").granted.length === 0,
    "not even a superadmin gets the old blanket grant");
}

// ── 5. Role bounds per capability ───────────────────────────────────────────
{
  const all = [...SIDE_EFFECT_CAPABILITIES];
  const analyst = resolveGrantedCapabilities({ grantedActions: all }, "analyst");
  // Analyst-tier capabilities only: ticket creation and drafting a DISABLED
  // playbook (inert until a human enables it). Containment stays admin.
  ok(analyst.granted.slice().sort().join(",") === "create_ticket,draft_response_playbook",
    "an analyst asking for everything gets only the analyst-tier capabilities (create_ticket, draft_response_playbook)");
  ok(analyst.refused.every((r) => /requires role admin/.test(r.reason)),
    "…the rest refused for role, explicitly");

  ok(resolveGrantedCapabilities({ grantedActions: all }, "admin").granted.length === all.length,
    "an admin asking for everything gets everything they asked for");
  ok(resolveGrantedCapabilities({ grantedActions: all }, "viewer").granted.length === 0,
    "a viewer gets nothing");
  ok(resolveGrantedCapabilities({ grantedActions: all }, null).granted.length === 0,
    "a missing role gets nothing");
}

// ── 6. Grants are explicit, bounded and non-forgeable ───────────────────────
{
  ok(resolveGrantedCapabilities({ grantedActions: ["enrich_ip"] }, "admin").granted.length === 0,
    "a READ action is not grantable as a capability — the model covers world-changing actions only");
  ok(resolveGrantedCapabilities({ grantedActions: ["../../etc/passwd", "", null, 42] as any }, "admin").granted.length === 0,
    "junk entries grant nothing and do not throw");
  ok(resolveGrantedCapabilities({}, "admin").granted.length === 0, "an absent grant is an empty grant");
  ok(resolveGrantedCapabilities(null, "admin").granted.length === 0, "a null body is an empty grant");
  ok(resolveGrantedCapabilities({ grantedActions: ["block_ip", "block_ip"] }, "admin").granted.length === 1,
    "a duplicated request grants the capability once");

  // The policy hash binds the grant — mutating it after issue must not confer authority.
  const run = newAgentRun(P("admin"), ["create_ticket"]);
  const forged: any = { ...run, granted: [...SIDE_EFFECT_CAPABILITIES] };
  ok(checkCapability(forged, "isolate_host").allowed === false,
    "widening a run's grant after issue is refused — the policy hash no longer matches");
  ok(computePolicyHash(["a", "b"]) === computePolicyHash(["b", "a"]),
    "the policy hash is order-independent");
  ok(computePolicyHash(["block_ip"]) !== computePolicyHash(["isolate_host"]),
    "…and distinguishes different grants");
}

// ── 7. Grants expire with the run ───────────────────────────────────────────
{
  const now = new Date("2026-08-05T12:00:00Z");
  const run = newAgentRun(P("admin"), ["isolate_host"], now);
  ok(checkCapability(run, "isolate_host", now).allowed === true, "a fresh grant is valid");
  ok(checkCapability(run, "isolate_host", new Date(+now + (RUN_TTL_SECS - 5) * 1000)).allowed === true,
    "…still valid just inside the TTL");
  const late = checkCapability(run, "isolate_host", new Date(+now + (RUN_TTL_SECS + 5) * 1000));
  ok(late.allowed === false && /expired/.test((late as any).reason),
    "…and refused past it — a grant is for one investigation, not a standing permission");
  ok(checkCapability({ ...run, expiresAt: "not-a-date" } as any, "isolate_host", now).allowed === false,
    "an unparseable expiry fails closed");
  ok(checkCapability(null, "isolate_host", now).allowed === false, "no identity fails closed");
  ok(checkCapability(undefined, "isolate_host", now).allowed === false, "undefined identity fails closed");
}

// ── 8. Provenance is signed, verifiable and safe to store ───────────────────
{
  const run = newAgentRun(P("admin"), ["isolate_host"]);
  run.modelId = "claude-opus-5";
  const params = { hostname: "dc01.corp.example", reason: "beaconing to evil-c2.example" };
  const prov = buildActionProvenance(run, "isolate_host", params, "allowed");

  ok(verifyActionProvenance(prov) === true, "a genuine provenance record verifies");
  ok(prov.runId === run.runId && prov.policyHash === run.policyHash,
    "…binding the action to the run and its grant");
  ok(prov.modelId === "claude-opus-5",
    "…naming WHICH model reasoned its way to isolating a host, not merely 'the AI'");
  ok(prov.agentType === AI_AGENT_TYPE && prov.agentVersion.length > 0,
    "…and the agent type + platform version");
  ok(prov.userId === "u1" && prov.role === "admin" && prov.tenantId === "t1",
    "…and the accountable principal");

  // Params are hashed, never embedded — they can carry attacker-authored text.
  const blob = JSON.stringify(prov);
  ok(!blob.includes("dc01.corp.example") && !blob.includes("evil-c2.example"),
    "parameters are hashed, not embedded — an audit record must be safe to store and display");
  ok(prov.paramsHash.length === 64, "…as a sha256 digest");
  ok(buildActionProvenance(run, "isolate_host", { b: 2, a: 1 }, "allowed").paramsHash
     === buildActionProvenance(run, "isolate_host", { a: 1, b: 2 }, "allowed").paramsHash,
    "…canonicalised, so key order does not change the digest");

  // Tamper evidence on every bound field.
  for (const [field, value] of [
    ["action", "block_ip"], ["decision", "refused"], ["runId", "someone-elses-run"],
    ["userId", "u2"], ["tenantId", "t2"], ["policyHash", "0".repeat(64)], ["modelId", "some-other-model"],
  ] as const) {
    ok(verifyActionProvenance({ ...prov, [field]: value } as any) === false,
      `a record with a tampered ${field} fails verification`);
  }
  ok(verifyActionProvenance({ ...prov, signature: "" } as any) === false, "an empty signature fails");
  ok(verifyActionProvenance(null) === false, "a missing record fails");

  // A refusal is recorded just as fully as a permission.
  const refused = buildActionProvenance(run, "block_ip", { ip: "1.2.3.4" }, "refused", "capability not granted");
  ok(verifyActionProvenance(refused) === true && refused.decision === "refused",
    "a REFUSED attempt produces an equally verifiable record");
  ok(refused.reason === "capability not granted", "…carrying why it was refused");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
