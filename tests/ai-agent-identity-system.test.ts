/**
 * The agent identity system: four bound layers, attested, policy-checked,
 * behaviourally watched, and fail-closed at every stage.
 *
 * BEFORE: the AI investigator had a run identity (2.803.0) and could be revoked
 * (2.810.0), but its "identity" was a server-minted record that nothing outside
 * this process could check. There was no instance key, so no verifier holding
 * only a public key could tell a genuine agent request from one fabricated by
 * any other component. Authorisation was a hardcoded role table, not a policy an
 * operator could write. And nothing watched the action STREAM: an agent that
 * held a capability could exercise it at any rate, in any pattern, forever.
 *
 * AFTER: `server/aiAgentContract.ts` defines the four-layer binding, and five
 * modules implement it — keys, policy, service (the AIS), gateway, behavior.
 *
 * This file drives the REAL exported decision functions. It never reimplements
 * a verdict: every assertion below calls the same code the execution loop calls,
 * so reverting the implementation makes these fail rather than pass against
 * broken code.
 *
 * Run:
 *   npx tsx tests/ai-agent-identity-system.test.ts
 */
// A PLACEHOLDER, not a database. These server modules reach server/db, which
// throws at IMPORT time when DATABASE_URL is unset, and this gate runs in the
// DB-free `typecheck-and-tests` lane. Nothing here opens a connection.
//
// The VALUE imports below are dynamic for the same reason: ESM hoists every
// static import above this assignment, so one static server import is enough to
// reach server/db before the placeholder is set. `import type` stays static —
// types are erased at compile time and never trigger a module load.
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import type { LayeredAgentIdentity, AttestationToken, AgentDecisionRecord } from "../server/aiAgentContract";
const { ATTESTATION_SCOPE, bindingHash, canonicalRequest, canonicalToken, ATTESTATION_TTL_SECS, INSTANCE_TTL_SECS, CLOCK_SKEW_SECS, BEHAVIOR_ESCALATE_SCORE, BEHAVIOR_CONTAIN_SCORE } = await import("../server/aiAgentContract");
const { KEY_SCOPE, newInstanceIdentity, generateInstanceKeyPair, signVerificationRequest, verifyVerificationRequest, verifyInstanceSignature, signAsInstance, getInstancePublicKey, dropInstanceKey, instanceKeyStats, sweepExpiredInstanceKeys, __setMaxInstanceKeysForTests, __resetInstanceKeysForTests, MAX_LIVE_INSTANCE_KEYS } = await import("../server/aiAgentKeys");
import type { PolicyRule, PolicyEffect } from "../server/aiAgentContract";
import type { PolicyContext } from "../server/aiAgentPolicy";
import { readRouteSource } from "./_route-source";
const { evaluatePolicy, computePolicySetHash, setActivePolicyRules, getActivePolicyHash, DEFAULT_POLICY_RULES, __setPolicyRulesForTests, __resetPolicyRulesForTests, validatePolicyRule, MAX_POLICY_RULES } = await import("../server/aiAgentPolicy");
const { evaluateBehavior, recordDecision, behaviorStats, checkBehaviorWeightInvariants, BEHAVIOR_SIGNAL_WEIGHTS, MAX_TRACKED_PRINCIPALS, REFUSAL_BURST_MIN_DENIALS, __resetBehaviorForTests } = await import("../server/aiAgentBehavior");
const { issueAttestation, __setInstancesForTests, __resetInstancesForTests, __resetNoncesForTests } = await import("../server/aiAgentService");
const { verifyAgentAction, verifyDecisionRecord, __resetDecisionSinkForTests, canonicalDecisionPayload, buildDecisionRecord, MAX_NONCE_LENGTH } = await import("../server/aiAgentGateway");
const { AI_AGENT_TYPE } = await import("../server/aiAgentIdentity");
const { __setRevocationsForTests } = await import("../server/aiAgentRevocation");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, "..", p), "utf8");

const identity = (over: Partial<LayeredAgentIdentity> = {}): LayeredAgentIdentity => ({
  type: { family: "exsiem-investigator", version: "2.810.0", modelId: "claude", configHash: "cfg-a" },
  instance: newInstanceIdentity(),
  principal: { userId: "u-1", role: "admin", tenantId: "t1" },
  session: { sessionId: "s-1", goalHash: "g-1" },
  ...over,
});

// ── 1. The binding is a binding ─────────────────────────────────────────────
{
  const base = identity();
  const h = bindingHash(base);

  ok(/^[0-9a-f]{64}$/.test(h), "bindingHash produces a sha256 hex digest");
  ok(bindingHash({ ...base }) === h, "…stable for the same four layers");

  // Every layer must move the hash. A field that does not participate is a field
  // an attacker can vary freely while presenting a token minted for another value.
  const layers: Array<[string, LayeredAgentIdentity]> = [
    ["agent family", { ...base, type: { ...base.type, family: "other" } }],
    ["agent version", { ...base, type: { ...base.type, version: "9.9.9" } }],
    ["model id", { ...base, type: { ...base.type, modelId: "other-model" } }],
    ["config hash", { ...base, type: { ...base.type, configHash: "cfg-b" } }],
    ["instance id", { ...base, instance: { ...base.instance, instanceId: "other" } }],
    ["instance public key", { ...base, instance: { ...base.instance, publicKey: "AAAA" } }],
    ["tenant", { ...base, principal: { ...base.principal, tenantId: "t2" } }],
    ["user", { ...base, principal: { ...base.principal, userId: "u-2" } }],
    ["role", { ...base, principal: { ...base.principal, role: "analyst" } }],
    ["session id", { ...base, session: { ...base.session, sessionId: "s-2" } }],
    ["goal", { ...base, session: { ...base.session, goalHash: "g-2" } }],
  ];
  for (const [name, variant] of layers) {
    ok(bindingHash(variant) !== h, `changing the ${name} changes the binding — it cannot be varied under a token minted for another value`);
  }
}

// ── 2. Canonical bytes are unambiguous ──────────────────────────────────────
{
  const id = identity();
  const token: AttestationToken = {
    tokenId: "tok-1", instanceId: id.instance.instanceId, binding: bindingHash(id),
    policyHash: "p-1", capabilities: ["isolate_host", "block_ip"],
    issuedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2026-01-01T00:05:00.000Z", signature: "sig",
  };
  const req = { identity: id, token, action: "isolate_host", params: { hostname: "h1", force: true }, nonce: "n-1", requestedAt: "2026-01-01T00:00:01.000Z" };

  // Param ORDER must not change the bytes, or a signer and a verifier that
  // serialise the same object differently would disagree about a valid request.
  const reordered = { ...req, params: { force: true, hostname: "h1" } };
  ok(canonicalRequest(req) === canonicalRequest(reordered),
    "canonicalRequest is insensitive to param key order — signer and verifier agree on the same request");
  ok(canonicalRequest({ ...req, params: { hostname: "h2", force: true } }) !== canonicalRequest(req),
    "…and sensitive to param VALUES, so the target host is inside the signature");
  ok(canonicalRequest({ ...req, action: "block_ip" }) !== canonicalRequest(req),
    "…and to the action");
  ok(canonicalRequest({ ...req, nonce: "n-2" }) !== canonicalRequest(req),
    "…and to the nonce, which is what makes a captured request non-replayable");

  const { signature: _s, ...tokenBody } = token;
  ok(canonicalToken(tokenBody) === canonicalToken({ ...tokenBody, capabilities: ["block_ip", "isolate_host"] }),
    "canonicalToken sorts capabilities — the same grant hashes the same either way");
  ok(canonicalToken(tokenBody) !== canonicalToken({ ...tokenBody, capabilities: ["block_ip", "isolate_host", "run_playbook"] }),
    "…but an EXTRA capability changes the bytes, so a grant cannot be widened after signing");
  ok(canonicalToken(tokenBody) !== canonicalToken({ ...tokenBody, binding: "0".repeat(64) }),
    "…and the token commits to the binding");
}

// ── 3. Instance keys: real signatures, fail-closed everywhere ───────────────
{
  __resetInstanceKeysForTests();
  const id = identity();
  const token: AttestationToken = {
    tokenId: "tok-1", instanceId: id.instance.instanceId, binding: bindingHash(id),
    policyHash: "p-1", capabilities: ["isolate_host"],
    issuedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2026-01-01T00:05:00.000Z", signature: "sig",
  };
  const req = { identity: id, token, action: "isolate_host", params: { hostname: "dc-01" }, nonce: "n-1", requestedAt: "2026-01-01T00:00:01.000Z" };

  const sig = signVerificationRequest(id.instance.instanceId, req);
  ok(typeof sig === "string" && sig!.length > 0, "an instance can sign its own request");
  ok(verifyVerificationRequest(id.instance.publicKey, { ...req, signature: sig! }) === true,
    "…and a verifier holding only the PUBLIC key accepts it — non-repudiation across a boundary");

  ok(verifyVerificationRequest(id.instance.publicKey, { ...req, params: { hostname: "laptop-99" }, signature: sig! }) === false,
    "swapping the target host after signing is rejected — the argument is inside the signature");
  ok(verifyVerificationRequest(id.instance.publicKey, { ...req, action: "block_ip", signature: sig! }) === false,
    "…so is swapping the action");
  ok(verifyVerificationRequest(id.instance.publicKey, { ...req, nonce: "n-2", signature: sig! }) === false,
    "…so is replaying under a different nonce");

  // Another tenant's agent cannot present the first one's request.
  const other = identity();
  ok(verifyVerificationRequest(other.instance.publicKey, { ...req, signature: sig! }) === false,
    "another instance's public key does not verify it");
  ok(signVerificationRequest(other.instance.instanceId, req) === null,
    "…and an instance refuses to sign a request that names somebody else");

  // Structural garbage must be refused, never thrown on and never accepted.
  ok(verifyInstanceSignature(id.instance.publicKey, "x", "not-base64url!!") === false, "a malformed signature is rejected, not thrown on");
  ok(verifyInstanceSignature(id.instance.publicKey, "x", "AAAA") === false, "a wrong-length signature is rejected");
  ok(verifyInstanceSignature("not-a-key", "x", sig!) === false, "a malformed public key is rejected");
  ok(verifyInstanceSignature("", "x", sig!) === false, "an empty public key is rejected");
  ok(verifyVerificationRequest(id.instance.publicKey, { ...req, signature: "" } as any) === false, "an empty signature is rejected");
  ok(signAsInstance("no-such-instance", "payload") === null,
    "signing for an unknown instance returns null — never a placeholder a caller could forward");

  // Lifecycle.
  ok(getInstancePublicKey(id.instance.instanceId) === id.instance.publicKey, "the public half is retrievable");
  ok(dropInstanceKey(id.instance.instanceId) === true, "an instance key can be dropped");
  ok(getInstancePublicKey(id.instance.instanceId) === null, "…and is then unknown");
  ok(signAsInstance(id.instance.instanceId, "payload") === null, "…and can no longer sign — a dropped instance is inert, not degraded");

  // Bounded by construction: a spawn loop evicts rather than growing the heap.
  __setMaxInstanceKeysForTests(3);
  for (let i = 0; i < 12; i++) generateInstanceKeyPair();
  ok(instanceKeyStats().live <= 3, "the key store is bounded — a spawn loop cannot grow the heap without limit");
  ok(instanceKeyStats().evicted > 0, "…and eviction is counted, not silent");
  __resetInstanceKeysForTests();

  ok(MAX_LIVE_INSTANCE_KEYS > 0 && INSTANCE_TTL_SECS > ATTESTATION_TTL_SECS,
    "an instance registration outlives a single attestation token but is still bounded");
  ok(CLOCK_SKEW_SECS > 0 && CLOCK_SKEW_SECS < ATTESTATION_TTL_SECS,
    "skew tolerance is smaller than the token lifetime — it widens the window, it does not replace it");
}

// ── 4. The honest scope statement is machine-readable, not marketing ────────
{
  ok(ATTESTATION_SCOPE.doesNotProve.some(s => /runtime holding the private key is uncompromised/.test(s)),
    "the contract states in code that this is NOT runtime attestation");
  ok(ATTESTATION_SCOPE.doesNotProve.some(s => /prompt-injected/.test(s)),
    "…and that a signature does not mean the agent chose the action freely");
  // This section's premise is that the scope statement is MACHINE-READABLE, and
  // this assertion was the one in it that was not: it grepped the module's
  // header comment for "NOT runtime attestation" and for a sentence about the
  // process, both of which a tidy-up of the prose would erase without changing
  // anything. aiAgentKeys.ts re-exports the contract as KEY_SCOPE for exactly
  // this reason — "so the caveat travels with the module" — so read the value.
  // KEY_SCOPE comes from the same destructured import as the rest of the
  // module above — a second `await import` of the file was redundant.
  ok(KEY_SCOPE === ATTESTATION_SCOPE,
    "the signing module re-exports the contract itself, so its limitation cannot drift from the contract's");
  ok(KEY_SCOPE.doesNotProve.some((s: string) => /runtime holding the private key is uncompromised/.test(s)),
    "…and the caveat that reaches a caller of the signing module says the key lives in the process it protects against");
}

// ── 4a. IPv6, and the cost of evaluating a policy ───────────────────────────
// Two things previously taken on trust. The CIDR engine is hand-rolled on
// BigInt with no dependency, and IPv6 is where hand-rolled address parsing goes
// wrong; and the policy engine runs on every side-effecting action, so its cost
// is a availability property, not a footnote.
{
  const cidrRule = (value: string[]): PolicyRule[] => ([
    { id: "d", agentFamily: "exsiem-investigator", actions: ["block_ip"], tenantId: null,
      constraints: [{ field: "ip", op: "cidr_in", value }], effect: "deny", priority: 1 } as PolicyRule,
    { id: "a", agentFamily: "exsiem-investigator", actions: ["block_ip"], tenantId: null,
      effect: "allow", priority: 1 } as PolicyRule,
  ]);
  const hits = (cidrs: string[], ip: any) => evaluatePolicy(cidrRule(cidrs), {
    agentFamily: "exsiem-investigator", role: "admin", tenantId: "t1",
    action: "block_ip", params: { ip },
  }).effect === "deny";

  // v6 containment, including the compressed and IPv4-mapped forms that a
  // hand-rolled parser most often gets wrong.
  ok(hits(["::1/128"], "::1"), "IPv6 loopback is matched by ::1/128");
  ok(hits(["2001:db8::/32"], "2001:db8::1"), "a v6 prefix contains an address inside it");
  ok(hits(["2001:db8::/32"], "2001:0db8:0000:0000:0000:0000:0000:0001"),
    "…in fully expanded form as well as compressed — the same address either way");
  ok(!hits(["2001:db8::/32"], "2001:db9::1"), "…and does not contain one outside it");
  ok(hits(["fe80::/10"], "fe80::abcd"), "link-local is matched by its /10");
  ok(hits(["::ffff:10.0.0.0/104"], "::ffff:10.0.0.5"),
    "an IPv4-mapped v6 address is folded correctly rather than mis-parsed at the dotted tail");
  ok(hits(["::/0"], "2001:db8::1"), "a v6 default route contains everything v6");

  // Families must not cross. A v4 address inside a v6 prefix — or the reverse —
  // would silently widen or narrow every address-scoped rule.
  ok(!hits(["::/0"], "10.0.0.1"), "a v6 default route does NOT contain a v4 address");
  ok(!hits(["0.0.0.0/0"], "2001:db8::1"), "…nor a v4 default route a v6 address");

  // Boundaries, where off-by-one in a mask shows up.
  ok(hits(["10.0.0.0/8"], "10.255.255.255"), "the top of a v4 range is inside it");
  ok(!hits(["10.0.0.0/8"], "11.0.0.0"), "…and the address just past it is not");
  ok(hits(["2001:db8::/127"], "2001:db8::1"), "a /127 contains both of its addresses");
  ok(!hits(["2001:db8::/127"], "2001:db8::2"), "…and not the third");

  // Malformed prefixes are a RULE defect: they must not silently match nothing,
  // because for a deny that is a bypass. (Section 5 asserts the argument side.)
  for (const bad of ["10.0.0.0/33", "2001:db8::/129", "10.0.0.0", "notanetwork/8", "10.0.0.0/-1"]) {
    ok(hits([bad], "10.0.0.1"),
      `a malformed prefix (${bad}) leaves the deny in force — an unevaluable rule must not become a hole`);
  }

  // Cost. This runs per side-effecting action, and a policy set is operator-
  // supplied, so an operator with a large rule set must not be paying seconds.
  const bigSet: PolicyRule[] = Array.from({ length: MAX_POLICY_RULES }, (_, i) => ({
    id: `r-${i}`, agentFamily: "exsiem-investigator", actions: ["isolate_host"],
    tenantId: null, minRole: "admin", effect: "allow", priority: i,
    constraints: [{ field: "hostname", op: "matches", value: `^host-${i}-[a-z0-9]{1,20}$` }],
  } as PolicyRule));
  const benchCtx: PolicyContext = {
    agentFamily: "exsiem-investigator", role: "admin", tenantId: "t1",
    action: "isolate_host", params: { hostname: "host-499-abc123" },
  };
  evaluatePolicy(bigSet, benchCtx);                       // warm the regex cache
  const t0 = Date.now();
  const ITER = 1000;
  for (let i = 0; i < ITER; i++) evaluatePolicy(bigSet, benchCtx);
  const perCall = (Date.now() - t0) / ITER;
  console.log(`  [measured] policy: ${MAX_POLICY_RULES} rules x ${ITER} decisions = ${perCall.toFixed(3)}ms/action`);
  ok(perCall < 5,
    `evaluating a full ${MAX_POLICY_RULES}-rule set costs ${perCall.toFixed(3)}ms per action (budget 5ms) — measured here rather than asserted in a comment`);

  // The ReDoS gate: a catastrophic pattern must be REFUSED, and refusing it must
  // not open a hole. An unsafe regex is a rule defect, so the deny still applies.
  const evilDeny: PolicyRule[] = [
    { id: "evil", agentFamily: "exsiem-investigator", actions: ["isolate_host"], tenantId: null,
      constraints: [{ field: "hostname", op: "matches", value: "(a+)+$" }],
      effect: "deny", priority: 1 } as PolicyRule,
    { id: "allow", agentFamily: "exsiem-investigator", actions: ["isolate_host"], tenantId: null,
      effect: "allow", priority: 1 } as PolicyRule,
  ];
  const evilStart = Date.now();
  const evilVerdict = evaluatePolicy(evilDeny, {
    ...benchCtx, params: { hostname: "a".repeat(60) + "!" },
  });
  const evilMs = Date.now() - evilStart;
  ok(evilVerdict.effect === "deny",
    "a rule carrying a catastrophic regex still DENIES — the pattern is rejected, and a rejected deny applies rather than evaporating");
  console.log(`  [measured] ReDoS gate: catastrophic pattern rejected in ${evilMs}ms`);
  ok(evilMs < 100,
    `…without backtracking: ${evilMs}ms on an input that makes (a+)+$ hang if it is ever executed`);
  ok(validatePolicyRule(evilDeny[0]).length > 0,
    "…and validatePolicyRule names it, so an operator sees the defect while writing the rule");
}

// ── 4b. The gateway is actually REACHED ─────────────────────────────────────
// A verification flow nothing calls is decoration. These pin the wiring, because
// every part of it is the kind that silently stops being called.
{
  const ag = read("server/agenticAI.ts");
  const rt = readRouteSource();
  const idx = read("server/index.ts");

  ok(/await context\.verifyAction\(step\.action, step\.params \|\| \{\}\)/.test(ag),
    "the execution loop routes every side-effecting action through the gateway");
  ok(/no verification gateway for this run/.test(ag),
    "…and a run with an identity but NO gateway refuses side effects rather than proceeding unverified");
  ok(/verification gateway failed/.test(ag),
    "…and a gateway that throws denies, rather than the exception being swallowed into an allow");
  ok(/authorizeAgentAction\(context\.agentRun, step\.action\)/.test(ag),
    "…while the local capability + revocation check still runs, so neither subsumes the other");

  ok(/registerInstance\(\{/.test(rt) && /generateInstanceKeyPair\(\)/.test(rt),
    "the investigate route registers an agent instance with its own key pair");
  ok(/side effects will be refused/.test(rt),
    "…and a failed registration refuses side effects instead of degrading to unverified");
  ok(/dropInstanceKey\(agentInstanceId\)/.test(rt) && /expireInstance\(agentInstanceId/.test(rt),
    "…and the instance dies with the request, so its key never outlives the investigation");
  ok(/granted\.includes\(action as any\) \? \[action\] : \[\]/.test(rt),
    "…minting a token per action, scoped to that one capability rather than the whole grant");

  ok(/ensureAgentServiceTables\(\), ensureDecisionTable\(\)/.test(idx),
    "the identity tables are provisioned PER PROCESS — every worker verifies its own requests");
  ok(/agent side effects stay refused until it recovers/.test(idx),
    "…and a failed init leaves the gateway denying rather than unguarded");

  // The admin surface exists and is admin-only.
  for (const path of ["/api/ai-agent/instances", "/api/ai-agent/decisions", "/api/ai-agent/policy"]) {
    ok(new RegExp(`"${path}", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation`).test(rt),
      `${path} is admin-only and tenant-scoped`);
  }
  ok(/ai_agent_policy_changed/.test(rt),
    "changing the policy is a security event in its own right and is audited");
}

// ── 5. Policy: deny is not outvoted, and no rule means no ───────────────────
{
  const ctx = (over: Partial<PolicyContext> = {}): PolicyContext => ({
    agentFamily: "exsiem-investigator", role: "admin", tenantId: "t1",
    action: "isolate_host", params: { hostname: "dc-01" }, ...over,
  });
  const R = (o: Partial<PolicyRule> & { id: string; effect: PolicyEffect }): PolicyRule => ({
    agentFamily: "exsiem-investigator", tenantId: null, ...o,
  } as PolicyRule);

  ok(evaluatePolicy([], ctx()).effect === "deny",
    "an EMPTY rule set denies — least privilege is the floor, not something a rule set must remember to state");
  ok(evaluatePolicy(null, ctx()).effect === "deny",
    "an UNAVAILABLE rule set denies rather than falling through to allow");

  const allowAll = R({ id: "allow-all", effect: "allow", priority: 1000 });
  ok(evaluatePolicy([allowAll], ctx()).effect === "allow", "a matching allow allows");
  ok(evaluatePolicy([allowAll], ctx()).ruleId === "allow-all",
    "…and the decision names the rule that produced it, so the audit record is reproducible");

  // The single most important property: a deny cannot be outranked.
  const denyLow = R({ id: "deny-low", effect: "deny", priority: 1 });
  ok(evaluatePolicy([allowAll, denyLow], ctx()).effect === "deny",
    "a deny at priority 1 beats an allow at priority 1000 — deny is not a vote");
  ok(evaluatePolicy([denyLow, allowAll], ctx()).effect === "deny",
    "…in either rule order");

  // Escalate sits between: it beats allow, loses to deny.
  const esc = R({ id: "esc", effect: "escalate", priority: 1 });
  ok(evaluatePolicy([allowAll, esc], ctx()).effect === "escalate", "escalate beats allow");
  ok(evaluatePolicy([esc, denyLow], ctx()).effect === "deny", "…and loses to deny");

  // Tenancy. A rule scoped to one tenant must never decide another's action.
  const t1Allow = R({ id: "t1-allow", effect: "allow", tenantId: "t1" });
  ok(evaluatePolicy([t1Allow], ctx({ tenantId: "t1" })).effect === "allow", "a tenant-scoped allow applies to its own tenant");
  ok(evaluatePolicy([t1Allow], ctx({ tenantId: "t2" })).effect === "deny",
    "…and NOT to another tenant, which falls back to the default deny");
  ok(evaluatePolicy([allowAll], ctx({ tenantId: "" })).effect === "deny",
    "a request with no tenant scope is denied — there is nothing to scope the decision to");

  // A malformed rule must deny the whole evaluation, not be skipped: the entry
  // that could not be understood might have been the deny.
  ok(evaluatePolicy([allowAll, { id: "junk", effect: "sideways" } as any], ctx()).effect === "deny",
    "a rule with an unrecognised effect denies the whole set — a skipped rule could have been the deny");
  ok(evaluatePolicy([allowAll, null as any], ctx()).effect === "deny",
    "…as does a non-rule entry");

  // minRole is a floor, not a label.
  const adminOnly = R({ id: "admin-only", effect: "allow", minRole: "admin" });
  ok(evaluatePolicy([adminOnly], ctx({ role: "admin" })).effect === "allow", "an admin satisfies minRole admin");
  ok(evaluatePolicy([adminOnly], ctx({ role: "analyst" })).effect === "deny", "…an analyst does not");
  ok(evaluatePolicy([adminOnly], ctx({ role: null })).effect === "deny", "…and an unknown role satisfies no minimum");

  // The shipped defaults must actually gate the destructive actions.
  const byDefault = (action: string, role: string | null) =>
    evaluatePolicy(DEFAULT_POLICY_RULES as PolicyRule[], ctx({ action, role })).effect;
  ok(byDefault("isolate_host", "admin") === "allow", "by default an admin may isolate a host");
  ok(byDefault("isolate_host", "analyst") === "deny", "…and an analyst may not");
  ok(byDefault("isolate_host", "viewer") === "deny", "…nor a viewer");
  ok(byDefault("create_ticket", "analyst") === "allow", "opening a ticket is ordinary analyst work");
  ok(byDefault("run_playbook", "analyst") === "deny", "running a playbook is not");
  ok(byDefault("something_invented", "admin") === "deny",
    "an action no rule speaks to is denied, so adding an action to the catalogue cannot silently grant it");

  // Constraints are evaluated against the real params.
  const loopback = evaluatePolicy(DEFAULT_POLICY_RULES as PolicyRule[],
    ctx({ action: "block_ip", role: "admin", params: { ip: "127.0.0.1" } }));
  ok(loopback.effect === "deny", "the default set refuses to blocklist loopback");
  ok(evaluatePolicy(DEFAULT_POLICY_RULES as PolicyRule[],
    ctx({ action: "block_ip", role: "admin", params: { ip: "203.0.113.9" } })).effect === "allow",
    "…while an ordinary address is still blockable by an admin");

  // Role ranking must not read through Object.prototype. `ROLE_RANK["constructor"]`
  // on an object literal is the Object FUNCTION, not undefined, so a `?? -1`
  // fallback never fires and the resulting comparison is NaN-false — i.e. "the
  // minimum is satisfied". A principal whose role string happened to be
  // "constructor" would have passed every minRole gate in the rule set.
  for (const poison of ["constructor", "__proto__", "toString", "valueOf", "hasOwnProperty"]) {
    ok(evaluatePolicy([adminOnly], ctx({ role: poison })).effect === "deny",
      `a role named "${poison}" does not satisfy minRole — role ranking never reads through Object.prototype`);
  }

  // An argument the engine cannot decide on must not DISARM a deny. Reporting
  // "does not match" would mean sending "127.1" instead of "127.0.0.1" walks
  // straight past the shipped loopback guard.
  for (const undecidable of ["127.1", "0x7f000001", "0177.0.0.1", 42, { ip: "127.0.0.1" }, ["127.0.0.1"]]) {
    ok(evaluatePolicy(DEFAULT_POLICY_RULES as PolicyRule[],
      ctx({ action: "block_ip", role: "admin", params: { ip: undecidable } })).effect === "deny",
      `an unparseable address (${JSON.stringify(undecidable)}) leaves the loopback deny in force — undecidable is not clean`);
  }
  // An ABSENT field is a different case, and deliberately so: it is a decided
  // fact about the data ("this action names no ip"), not an undecidable one, so
  // the loopback deny does not fire. That is safe precisely because the deny is
  // about a *value* — an action that names no address cannot block loopback —
  // and the two cases must stay distinguishable, or every deny with a constraint
  // would fire on every action that happens not to carry that field.
  ok(evaluatePolicy(DEFAULT_POLICY_RULES as PolicyRule[],
    ctx({ action: "block_ip", role: "admin", params: {} })).effect === "allow",
    "an ABSENT field is decided, not undecidable — a value-scoped deny does not fire on an action that names no value");

  // A malformed policy set is refused ENTIRELY — a half-applied policy is one
  // nobody wrote.
  __resetPolicyRulesForTests();
  const before = getActivePolicyHash();
  const refused = setActivePolicyRules([allowAll, { id: "bad", effect: "nonsense" } as any]);
  ok(refused.installed === false, "a rule set containing one bad rule is refused");
  ok(getActivePolicyHash() === before, "…and the previous set stays in force, rather than being partly replaced");
  __resetPolicyRulesForTests();

  // The hash commits to the rule set so a policy edit invalidates outstanding tokens.
  ok(computePolicySetHash([allowAll]) === computePolicySetHash([allowAll]), "the policy hash is stable");
  ok(computePolicySetHash([allowAll, denyLow]) === computePolicySetHash([denyLow, allowAll]),
    "…order-independent, so re-ordering rules does not needlessly invalidate every token");
  ok(computePolicySetHash([allowAll]) !== computePolicySetHash([allowAll, denyLow]),
    "…but adding a rule DOES change it, so a token cannot outlive the policy it was issued under");
}

// ── 6. Behavior: cold start is not an anomaly, unevaluable is not clean ─────
{
  __resetBehaviorForTests();
  const Q = { tenantId: "t1", principalKey: "u-1", action: "isolate_host" };

  // The failure this module exists to avoid: auto-containing everyone on day one.
  const cold = evaluateBehavior(Q);
  ok(cold.score === 0 && !cold.escalate && !cold.contain,
    "a principal with NO history scores nominal — absence of evidence is not evidence of anomaly");

  // But "could not be evaluated" must never read as "clean".
  const unusable = evaluateBehavior({ tenantId: "", principalKey: "u-1", action: "isolate_host" });
  ok(unusable.escalate === true && unusable.contain === false,
    "an UNEVALUABLE verdict escalates rather than passing — not knowing is not the same as nothing wrong");

  // Refusal burst, driven through the real recorder.
  __resetBehaviorForTests();
  const t0 = new Date("2026-03-02T12:00:00.000Z");
  for (let i = 0; i < REFUSAL_BURST_MIN_DENIALS; i++) {
    recordDecision({ tenantId: "t1", principalKey: "u-1", action: "isolate_host", decision: "deny", destructive: true, at: new Date(t0.getTime() + i * 1000) });
  }
  const burst = evaluateBehavior(Q, new Date(t0.getTime() + 60_000));
  ok(burst.signals.some(s => s.kind === "refusal_burst"), "a burst of refusals is detected");
  ok(burst.signals.every(s => /\d/.test(s.detail)),
    "…and every signal names the numbers that triggered it, so an escalation is explainable");

  // Distinct denied actions is a different shape from a burst.
  __resetBehaviorForTests();
  for (const a of ["isolate_host", "block_ip", "run_playbook"]) {
    recordDecision({ tenantId: "t1", principalKey: "u-1", action: a, decision: "deny", destructive: true, at: t0 });
  }
  const probing = evaluateBehavior(Q, new Date(t0.getTime() + 60_000));
  ok(probing.signals.some(s => s.kind === "policy_probing"),
    "walking the boundary across DISTINCT denied actions is detected separately from a stuck retry loop");

  // Tenancy: one tenant's behaviour must never score another's principal.
  __resetBehaviorForTests();
  for (let i = 0; i < REFUSAL_BURST_MIN_DENIALS + 3; i++) {
    recordDecision({ tenantId: "t1", principalKey: "u-1", action: "isolate_host", decision: "deny", destructive: true, at: new Date(t0.getTime() + i * 1000) });
  }
  ok(evaluateBehavior({ ...Q, tenantId: "t2" }, new Date(t0.getTime() + 60_000)).score === 0,
    "a burst under tenant t1 does not score t1's principal id under tenant t2");
  ok(evaluateBehavior({ ...Q, principalKey: "u-2" }, new Date(t0.getTime() + 60_000)).score === 0,
    "…nor a different principal in the same tenant");

  // The invariants that stop one noisy counter from halting a working agent.
  ok(checkBehaviorWeightInvariants().length === 0,
    "no single signal can escalate and no pair can contain — checked against the live weights, not asserted in prose");
  const weights = Object.values(BEHAVIOR_SIGNAL_WEIGHTS);
  ok(Math.max(...weights) < BEHAVIOR_ESCALATE_SCORE,
    "…escalation needs at least two independent observations");
  const [w1, w2] = [...weights].sort((a, b) => b - a);
  ok(w1 + w2 < BEHAVIOR_CONTAIN_SCORE,
    "…and auto-containment at least three");

  // A future-dated decision must be REFUSED, not recorded. The prune cutoff is
  // derived from the entry's own timestamp, so one decision stamped a year out
  // drops every real entry in the window — erasing a live refusal burst — and
  // parks the window far enough ahead that the sweeper never reclaims it.
  // Detection would go quiet with nothing in the record but a debug line.
  __resetBehaviorForTests();
  for (let i = 0; i < REFUSAL_BURST_MIN_DENIALS; i++) {
    recordDecision({ tenantId: "t1", principalKey: "u-1", action: "isolate_host", decision: "deny", destructive: true, at: new Date(t0.getTime() + i * 1000) });
  }
  const farFuture = new Date(t0.getTime() + 365 * 24 * 3600 * 1000);
  ok(recordDecision({ tenantId: "t1", principalKey: "u-1", action: "isolate_host", decision: "allow", destructive: true, at: farFuture }) === false,
    "a decision timestamped far ahead of this node's clock is refused, not recorded");
  ok(evaluateBehavior(Q, new Date(t0.getTime() + 60_000)).signals.some(s => s.kind === "refusal_burst"),
    "…and the burst already in the window survives it — a bad timestamp cannot erase live evidence");

  // The weights table is exported for tests and the audit trail, which makes an
  // unfrozen one a runtime disable switch: `= 0` silently zeroes a detector and
  // `= NaN` poisons every total.
  const before = BEHAVIOR_SIGNAL_WEIGHTS.refusal_burst;
  try { (BEHAVIOR_SIGNAL_WEIGHTS as any).refusal_burst = 0; } catch { /* frozen throws in strict mode */ }
  ok(BEHAVIOR_SIGNAL_WEIGHTS.refusal_burst === before,
    "the signal weight table is frozen — an exported mutable one is a runtime switch for turning detectors off");

  // Bounded: a hostile principal cannot grow the window map without limit.
  __resetBehaviorForTests();
  for (let i = 0; i < MAX_TRACKED_PRINCIPALS + 200; i++) {
    recordDecision({ tenantId: "t1", principalKey: `p-${i}`, action: "search_logs", decision: "allow", destructive: false, at: t0 });
  }
  ok(behaviorStats().principals <= MAX_TRACKED_PRINCIPALS,
    "the behaviour window map is bounded — a spray of principal ids cannot exhaust memory");
  __resetBehaviorForTests();
}

// ── 7. The gateway: every stage failure is a deny, and every path is recorded ─
async function gatewayChecks() {
  __resetInstanceKeysForTests();
  __resetPolicyRulesForTests();
  __resetBehaviorForTests();
  __resetNoncesForTests();
  __setRevocationsForTests([]);
  const sink: AgentDecisionRecord[] = [];
  const audit = { onDecision: (r: AgentDecisionRecord) => { sink.push(r); } };

  // A registered instance, signing for real.
  const inst = newInstanceIdentity();
  const id: LayeredAgentIdentity = {
    type: { family: AI_AGENT_TYPE, version: "2.810.0", modelId: "claude", configHash: "cfg-a" },
    instance: inst,
    principal: { userId: "u-1", role: "admin", tenantId: "t1" },
    session: { sessionId: "s-1", goalHash: "g-1" },
  };
  __setInstancesForTests([{
    instanceId: inst.instanceId, agentFamily: AI_AGENT_TYPE, agentVersion: "2.810.0",
    modelId: "claude", configHash: "cfg-a", publicKey: inst.publicKey,
    tenantId: "t1", userId: "u-1", role: "admin", sessionId: "s-1", goalHash: "g-1",
    binding: bindingHash(id), spawnedAt: inst.spawnedAt, expiresAt: inst.expiresAt,
    lastSeenAt: null, revokedAt: null,
  } as any]);

  const now = new Date();
  const token = await issueAttestation(inst.instanceId, getActivePolicyHash(), ["isolate_host"], { now });
  const sign = (over: Record<string, any> = {}, nonce = `n-${Math.random()}`) => {
    const body = {
      identity: id, token, action: "isolate_host", params: { hostname: "dc-01" },
      nonce, requestedAt: now.toISOString(), ...over,
    };
    return { ...body, signature: signVerificationRequest(inst.instanceId, body as any)! };
  };

  const allowed = await verifyAgentAction(sign(), { now, persist: false, ...audit });
  ok(allowed.decision === "allow" && allowed.stage === "decide",
    "a correctly signed, attested, policy-permitted action is allowed at the decide stage");
  ok(/^[0-9a-f]{64}$/.test(allowed.binding),
    "…and the result carries the binding, so an ALLOW is as provable as a deny");

  // Stage 1: presence. Each of these is a distinct refusal, not a generic 500.
  const missing = [
    [{ identity: undefined }, "identity"],
    [{ token: undefined }, "token"],
    [{ action: "" }, "action"],
    [{ nonce: "" }, "nonce"],
  ] as const;
  for (const [over, what] of missing) {
    const r = await verifyAgentAction({ ...sign(), ...over } as any, { now, persist: false, ...audit });
    ok(r.decision === "deny" && r.stage === "present", `a request with no ${what} is denied at the presence stage`);
  }

  // Stage 2: the signature must actually be checked against the REGISTERED key.
  const forged = { ...sign(), signature: signVerificationRequest(newInstanceIdentity().instanceId, sign() as any) ?? "AAAA" };
  const forgedResult = await verifyAgentAction(forged as any, { now, persist: false, ...audit });
  ok(forgedResult.decision === "deny" && forgedResult.stage === "verify_signature",
    "a request signed by a DIFFERENT instance is denied at the signature stage");

  const tampered = sign();
  const tamperedResult = await verifyAgentAction({ ...tampered, params: { hostname: "ceo-laptop" } } as any, { now, persist: false, ...audit });
  ok(tamperedResult.decision === "deny" && tamperedResult.stage === "verify_signature",
    "swapping the target host after signing is caught — the argument is inside the signature");

  // Anti-replay: the SAME signed request twice.
  const once = sign({}, "replay-me");
  const first = await verifyAgentAction(once as any, { now, persist: false, ...audit });
  const second = await verifyAgentAction(once as any, { now, persist: false, ...audit });
  ok(first.decision === "allow", "a fresh nonce is accepted");
  ok(second.decision === "deny" && second.stage === "check_attestation",
    "…and replaying that exact request is denied — the nonce is single use");

  // Revocation beats a perfectly valid token.
  __setRevocationsForTests([{ scope: "run", value: inst.instanceId, reason: "steered plan" }]);
  const revoked = await verifyAgentAction(sign() as any, { now, persist: false, ...audit });
  ok(revoked.decision === "deny" && revoked.stage === "check_attestation" && /revoked/.test(revoked.reason),
    "a revoked instance is refused as REVOKED, even holding a valid token — containment, not a token error");
  __setRevocationsForTests([]);

  // The token's capability list has to BITE. A token minted for create_ticket
  // must not authorise isolate_host just because policy would let an admin do
  // it — otherwise the narrowest grant the AIS can issue is worth exactly as
  // much as the widest, and per-action capabilities are decoration.
  const narrow = await issueAttestation(inst.instanceId, getActivePolicyHash(), ["create_ticket"], { now });
  const narrowReq = (() => {
    const body = {
      identity: id, token: narrow, action: "isolate_host",
      params: { hostname: "dc-01" }, nonce: "narrow-1", requestedAt: now.toISOString(),
    };
    return { ...body, signature: signVerificationRequest(inst.instanceId, body as any)! };
  })();
  const narrowResult = await verifyAgentAction(narrowReq as any, { now, persist: false, ...audit });
  ok(narrowResult.decision === "deny" && narrowResult.stage === "check_attestation",
    "a token granting only create_ticket does NOT authorise isolate_host, even where policy would permit it");
  ok(/capability/.test(narrowResult.reason),
    "…and the refusal names the token's missing capability, so re-attesting is the obvious fix");

  // The same instance, same policy, with the capability actually granted.
  const wide = await issueAttestation(inst.instanceId, getActivePolicyHash(), ["isolate_host"], { now });
  const wideReq = (() => {
    const body = {
      identity: id, token: wide, action: "isolate_host",
      params: { hostname: "dc-01" }, nonce: "wide-1", requestedAt: now.toISOString(),
    };
    return { ...body, signature: signVerificationRequest(inst.instanceId, body as any)! };
  })();
  ok((await verifyAgentAction(wideReq as any, { now, persist: false, ...audit })).decision === "allow",
    "…while the same action under a token that DOES carry the capability is allowed");

  // Editing the policy invalidates tokens issued under the old one. The token
  // commits to a policy hash, so a grant cannot outlive the rules it was made
  // under — an operator who tightens policy does not have to wait out the TTL.
  __setPolicyRulesForTests([{
    id: "no-isolate", agentFamily: AI_AGENT_TYPE, actions: ["isolate_host"],
    tenantId: null, effect: "deny", priority: 1,
  } as any]);
  const staleToken = await verifyAgentAction(sign() as any, { now, persist: false, ...audit });
  ok(staleToken.decision === "deny" && staleToken.stage === "check_attestation"
     && /policy/.test(staleToken.reason),
    "a token issued under the PREVIOUS policy stops validating the moment the policy changes");

  // …and with a token minted under the new policy, the deny lands at the policy
  // stage: the token is evidence of attestation, never authority over the rules.
  const freshToken = await issueAttestation(inst.instanceId, getActivePolicyHash(), ["isolate_host"], { now });
  const signFresh = (nonce: string) => {
    const body = {
      identity: id, token: freshToken, action: "isolate_host",
      params: { hostname: "dc-01" }, nonce, requestedAt: now.toISOString(),
    };
    return { ...body, signature: signVerificationRequest(inst.instanceId, body as any)! };
  };
  const policyDenied = await verifyAgentAction(signFresh("policy-1") as any, { now, persist: false, ...audit });
  ok(policyDenied.decision === "deny" && policyDenied.stage === "policy",
    "policy can refuse an action the attestation token granted — the token is evidence, not authority");
  __resetPolicyRulesForTests();

  // Every outcome left a signed record, and the records verify.
  ok(sink.length > 0, "every decision emitted an audit record");
  ok(sink.every(r => verifyDecisionRecord(r)), "…and every record verifies under the server secret");
  ok(sink.some(r => r.decision === "allow") && sink.some(r => r.decision === "deny"),
    "…on the allow path as well as the deny path — a refusal is as interesting as a permission");
  ok(sink.every(r => !JSON.stringify(r).includes("ceo-laptop") && !JSON.stringify(r).includes("dc-01")),
    "…with params HASHED, never embedded: an action argument can carry attacker-authored text");

  const forgedRecord = { ...sink.find(r => r.decision === "allow")!, decision: "deny" as const };
  ok(verifyDecisionRecord(forgedRecord) === false,
    "editing a decision record after the fact breaks its signature — the trail is tamper-evident");

  // Tamper-evidence is only real if the record-to-bytes mapping is injective.
  // `action` arrives in the request body and is checked for length, not content,
  // and the reason quotes it. Under a bare "|" join, moving the separator between
  // two adjacent fields yields the SAME canonical string and so the SAME HMAC —
  // meaning a database edit that rewrites WHICH ACTION the record says was
  // attempted would still verify.
  const baseRec = {
    binding: "b".repeat(64), instanceId: "i-1", agentFamily: AI_AGENT_TYPE,
    agentVersion: "1", modelId: null, tenantId: "t1", userId: "u-1",
    sessionId: "s-1", params: {}, decision: "allow" as const,
    stage: "decide" as const, reason: "r", policyRuleId: null, behaviorScore: null,
  };
  // instanceId and agentFamily are ADJACENT in the payload and both arrive from
  // the caller. Under a bare "|" join these two records serialise identically,
  // so one HMAC covers both and an edit moving the boundary — rewriting which
  // instance the record says acted — still verifies.
  const at = new Date("2026-03-02T12:00:00.000Z");
  const left = buildDecisionRecord({ ...baseRec, instanceId: "i-1|evil", agentFamily: AI_AGENT_TYPE, action: "isolate_host" }, at);
  const right = buildDecisionRecord({ ...baseRec, instanceId: "i-1", agentFamily: `evil|${AI_AGENT_TYPE}`, action: "isolate_host" }, at);
  const fix = (r: any) => canonicalDecisionPayload({ ...r, decisionId: "fixed" });
  ok(fix(left) !== fix(right),
    "two records differing only in where a separator sits between adjacent caller-controlled fields do NOT share a canonical payload");
  // The attack itself: take the signed record and edit the stored row so the
  // boundary moves, changing which instance it says acted. Its own signature
  // must stop verifying.
  ok(verifyDecisionRecord(left) === true, "a freshly built decision record verifies");
  ok(verifyDecisionRecord({ ...left, instanceId: "i-1", agentFamily: `evil|${AI_AGENT_TYPE}` }) === false,
    "…and re-partitioning its fields at the separator breaks it — which is what makes tamper-evidence real");

  // ── Nothing unauthenticated may steer anything ───────────────────────────
  // A deny is cheap: a request body alone earns one. So the two side effects a
  // decision has — the audit row and the behaviour-window entry — must come only
  // from outcomes that authenticated. Before stage 2 the tenant, user and agent
  // family are the request body's CLAIMED values, and those are the window key.
  __resetBehaviorForTests();
  const victim = { tenantId: "tenant-b", principalKey: "analyst-b", action: "isolate_host" };
  const preAuthSink: AgentDecisionRecord[] = [];
  const forgedIdentity: LayeredAgentIdentity = {
    type: { family: AI_AGENT_TYPE, version: "1", modelId: null, configHash: "c" },
    instance: { instanceId: "not-registered", publicKey: "A".repeat(60), spawnedAt: now.toISOString(), expiresAt: new Date(now.getTime() + 3600_000).toISOString() },
    principal: { userId: "analyst-b", role: "admin", tenantId: "tenant-b" },
    session: { sessionId: "s-x", goalHash: "g" },
  };
  for (const [i, act] of ["isolate_host", "block_ip", "run_playbook", "isolate_host", "block_ip", "run_playbook"].entries()) {
    await verifyAgentAction({
      identity: forgedIdentity, token, action: act, params: {},
      nonce: `forge-${i}`, requestedAt: now.toISOString(), signature: "z".repeat(80),
    } as any, { now, persist: false, onDecision: (r) => preAuthSink.push(r) });
  }
  ok(preAuthSink.length === 6 && preAuthSink.every(r => r.decision === "deny"),
    "six unauthenticated requests are all denied");
  const victimScore = evaluateBehavior(victim, now);
  ok(victimScore.score === 0 && victimScore.signals.length === 0,
    "…and NONE of them reached the behaviour window of the principal they merely named — an unauthenticated body cannot drive another tenant toward auto-containment");

  // Infrastructure refusals are not the agent's behaviour either. A revocation
  // mirror that has not loaded, or a policy edit, denies EVERY action from EVERY
  // agent; counted as refusals those auto-contain the fleet's healthy agents and
  // blame "behavioural containment" for what was an outage.
  __resetBehaviorForTests();
  __setRevocationsForTests([{ scope: "agent_type", value: AI_AGENT_TYPE, reason: "mirror cold" }]);
  for (let i = 0; i < 6; i++) {
    await verifyAgentAction(sign({}, `infra-${i}`) as any, { now, persist: false, ...audit });
  }
  __setRevocationsForTests([]);
  const fleet = evaluateBehavior({ tenantId: "t1", principalKey: "u-1", action: "isolate_host" }, now);
  ok(fleet.score === 0 && fleet.signals.length === 0,
    "…and a fleet-wide revocation denying every action does not read back as the agent behaving anomalously");

  // The cost of that choice, stated rather than hidden: an authenticated agent
  // probing beyond its own token's capabilities IS still counted, because that
  // refusal is a judgement about the action it chose.
  __resetBehaviorForTests();
  const probeToken = await issueAttestation(inst.instanceId, getActivePolicyHash(), ["create_ticket"], { now });
  for (const [i, act] of ["isolate_host", "block_ip", "run_playbook"].entries()) {
    const body = { identity: id, token: probeToken, action: act, params: {}, nonce: `probe-${i}`, requestedAt: now.toISOString() };
    await verifyAgentAction({ ...body, signature: signVerificationRequest(inst.instanceId, body as any)! } as any,
      { now, persist: false, ...audit });
  }
  ok(evaluateBehavior({ tenantId: "t1", principalKey: "u-1", action: "isolate_host" }, now)
       .signals.some(s => s.kind === "policy_probing"),
    "…while an AUTHENTICATED agent walking the boundary of its own capability list is counted — that refusal is about the action it chose");
  __resetBehaviorForTests();

  // Stage 1 must reject an over-long nonce itself, rather than spending a
  // database read, an Ed25519 verification and a full attestation validation
  // before refusing it — with a reason that names the wrong problem.
  ok(MAX_NONCE_LENGTH <= 128,
    "the gateway's nonce cap does not exceed the one the nonce store will actually accept");

  __resetDecisionSinkForTests();
  __resetInstancesForTests();
  __resetNoncesForTests();
  __resetInstanceKeysForTests();

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
}

gatewayChecks().catch((e) => { console.error(e); process.exit(1); });
