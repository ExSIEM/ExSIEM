/**
 * block_ip never asks the target host to block itself, and a queued agent
 * action is validated before it is signed.
 *
 * dispatchContainment located the agent for block_ip BY THE TARGET ADDRESS —
 * i.e. the agent running on the IP to be blocked — and queued it {ip: target}:
 * "block your own address". The agent's self-preservation guard refused, but
 * enqueue already counted as effected:true, so the SOAR step reported
 * "1/1 IP(s) blocked", onFailure never fired, and the early return meant the
 * perimeter-firewall tier was never tried. Nothing was blocked anywhere.
 * Separately, enqueueAgentAction skipped validateAction(), so a hostname
 * reached the agent as {ip:"web01"} and was rejected structurally — again
 * after the step had succeeded.
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

const src = readFileSync(new URL("../server/containmentDispatch.ts", import.meta.url), "utf8")
  .replace(/\/\/[^\n]*/g, "");

ok(/const agentLocator = verb === "isolate_host" \? target : \(opts\.hostHint \?\? ""\)/.test(src),
  "block_ip locates an agent by hostHint (the enforcer), never by the address being blocked");
ok(!/verb === "disable_user" \? \(opts\.hostHint \?\? ""\) : target/.test(src),
  "the old locator (target for everything but disable_user) is gone");

const enqueue = src.slice(src.indexOf("async function enqueueAgentAction("), src.indexOf("export async function dispatchContainment("));
ok(/validateAction\(actionType, params\)/.test(enqueue), "enqueueAgentAction runs validateAction() on the params");
ok(/if \(!validated\.ok\) throw/.test(enqueue), "…and refuses to sign/queue an action that fails it");
ok(enqueue.indexOf("validateAction(") < enqueue.indexOf("computeActionSignature("), "validation happens before signing");
ok(/import \{[^}]*validateAction[^}]*\} from "\.\/activeResponse"/.test(src), "validateAction is imported from activeResponse");

console.log(`\n  Containment block_ip dispatch: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
