/**
 * A durable audit row must name WHO did it, to WHICH tenant, and to WHAT.
 *
 * WHAT WAS WRONG (B57 AUDIT-001). The dual-write took the indexed `user_id` and
 * `tenant_id` columns from `req.user` only. Dozens of mutation handlers derive
 * the caller server-side and pass it inside `details` WITHOUT the Request — so
 * the row landed with a populated JSON blob and blank indexed columns. Audit
 * filtering, investigation and compliance reporting all key on those columns, so
 * "who changed this log source" was unanswerable without reading JSON.
 *
 * The manifest describes it as a legacy-call-site problem. It is 33 call sites:
 * log sources, alerts, correlation rules, compliance reports, integrations, SLA
 * configs, AI task assignments and Sigma rules — every one of them a
 * configuration or alert mutation an auditor would expect to attribute.
 *
 * `resource_id` had the matching defect: it fell back to `details.userId` before
 * `sourceId`/`agentId`/`ruleId`/`iocId`, so a source-creation row pointed its
 * resource at the ACTOR rather than the source that changed.
 *
 * AUDIT-002: revoking an agent credential — invalidating a machine identity —
 * wrote no durable audit event at all.
 *
 * WHY THIS FILE EXISTS AND NOT JUST THE FIX. The actor fallback is only safe
 * while `details.userId` means THE CALLER. At every one of the 33 sites it is a
 * bare `{ userId, … }` shorthand for a server-derived caller variable. A future
 * handler writing `auditLog(EVENT, { userId: req.params.id })` with no request argument
 * would silently record the TARGET of an action as the actor who performed it —
 * a forged attribution in the one table that exists to prevent that. The scan
 * below is what keeps the fallback honest.
 *
 * Usage: npx tsx tests/audit-attribution-durability.test.ts
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else if (p.endsWith(".ts")) out.push(p);
  }
  return out;
}

/** Every auditLog(...) call in server/, with its arguments as one flat string. */
function auditCalls(): Array<{ file: string; line: number; flat: string }> {
  const calls: Array<{ file: string; line: number; flat: string }> = [];
  for (const abs of walk(join(ROOT, "server"))) {
    const src = readFileSync(abs, "utf8");
    for (const m of src.matchAll(/auditLog\(/g)) {
      let i = m.index! + m[0].length, depth = 1;
      while (i < src.length && depth > 0) {
        if (src[i] === "(") depth++;
        else if (src[i] === ")") depth--;
        i++;
      }
      const raw = src.slice(m.index!, i);
      if (raw.length > 4000) continue;
      calls.push({
        file: abs.slice(ROOT.length + 1),
        line: src.slice(0, m.index!).split("\n").length,
        flat: raw.replace(/\s+/g, " "),
      });
    }
  }
  return calls;
}

const security = read("server/security.ts");
const routes = readRouteSource();

console.log("\n=== the indexed columns are filled from the request, or from a server-derived fallback ===");
{
  ok(/const durableUserId = userInfo\?\.id \?\?/.test(security),
    "the actor column prefers the authenticated request identity…");
  ok(/details\?\.userId/.test(security),
    "…and falls back to the caller the handler derived itself, rather than leaving it blank");
  ok(/const durableTenantId = userInfo\?\.tenantId \?\?/.test(security) && /details\?\.tenantId/.test(security),
    "the tenant column does the same");
  ok(/userId: durableUserId/.test(security) && /tenantId: durableTenantId/.test(security),
    "…and both are what the row is actually written with");
}

console.log("\n=== the resource column names the object that changed, not the actor ===");
{
  const m = /const durableResourceId = ([^;]+);/.exec(security);
  ok(!!m, "the resource id is chosen in one place");
  const order = m?.[1] ?? "";
  const idx = (k: string) => order.indexOf(k);
  // The actor is the LAST resort — a mutation that touched a source, agent,
  // rule or IOC must point at that object.
  for (const k of ["resourceId", "offenseId", "sourceId", "agentId", "ruleId", "iocId"]) {
    ok(idx(k) >= 0 && idx(k) < idx("userId"),
      `${k} is preferred over the actor's id when present`);
  }
  ok(idx("userId") >= 0, "…while the actor remains the final fallback for events that have no other subject");
}

console.log("\n=== revoking an agent credential leaves a durable, attributable record ===");
{
  ok(/'agent_revoked',/.test(security),
    "agent_revoked is on the durable-audit allowlist, so it is written to the event store and not only a log file");
  ok(/AGENT_REVOKED: 'agent_revoked'/.test(security),
    "…and the event type is a named constant, so a call-site typo cannot silently fall off that allowlist");

  const revoke = routes.slice(routes.indexOf('app.post("/api/agents/:id/revoke"'), routes.indexOf('app.post("/api/agents/:id/revoke"') + 1800);
  ok(/auditLog\(SecurityEvents\.AGENT_REVOKED/.test(revoke), "the revoke handler emits it");
  ok(/resourceType: "agent"/.test(revoke) && /resourceId: id/.test(revoke),
    "…naming the revoked agent as the resource");
  ok(/tenantId: \(agent as any\)\.tenantId/.test(revoke),
    "…the agent's own tenant, taken from the row rather than the request");
  ok(/}, req\);/.test(revoke),
    "…and passing the request, so the actor comes from the session and not from the body");
  ok(revoke.indexOf("assertTenantAccess") < revoke.indexOf("auditLog("),
    "…after the tenant check, so a refused revoke cannot write a success record");
}

console.log("\n=== the actor fallback can only ever record the ACTOR ===");
{
  // THE ASSERTION THAT KEEPS THE FIX SAFE. Where no Request is passed, the
  // actor column comes from details.userId — so that value must be the caller.
  // A bare `{ userId, … }` shorthand is a local the handler derived from the
  // session; `userId: <something else>` is not, and at several sites in this
  // codebase that "something else" is req.params.id — the TARGET of the action.
  const offenders: string[] = [];
  let checked = 0;
  for (const c of auditCalls()) {
    const passesReq = /,\s*(req|request)(\s+as\s+any)?\s*\)$/.test(c.flat);
    if (passesReq) continue;
    const assigned = /[{,]\s*userId\s*:\s*([^,}]+)/.exec(c.flat);
    if (!assigned) continue;
    checked++;
    const value = assigned[1].trim();
    // The login paths legitimately record the identity being asserted: there is
    // no session yet, and on a FAILURE the claimed subject is the only actor
    // there is. Everything else must use the derived-caller shorthand.
    const isClaimSubject = /^claims\??\.\??sub$/.test(value.replace(/\s/g, ""));
    if (!isClaimSubject) offenders.push(`${c.file}:${c.line} → userId: ${value}`);
  }
  ok(offenders.length === 0,
    offenders.length === 0
      ? `no auditLog call without a request assigns a non-caller value to userId (${checked} explicit assignment(s) checked, all login-subject)`
      : `these would record something other than the acting caller in the indexed actor column:\n      ${offenders.join("\n      ")}`);

  // And the shorthand sites are real and numerous — if this collapses to zero the
  // scan above has stopped finding anything and proves nothing.
  const shorthand = auditCalls().filter(c =>
    !/,\s*(req|request)(\s+as\s+any)?\s*\)$/.test(c.flat) && /[{,]\s*userId\s*[,}]/.test(c.flat));
  ok(shorthand.length >= 20,
    `the fallback actually carries the load: ${shorthand.length} request-less call sites pass the derived caller as shorthand`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} audit-attribution-durability: ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
process.exit(failed === 0 ? 0 : 1);
