/**
 * Agent Active Response Tests
 *
 * Exercises agent/exsiem-actions.js — the server-commanded privileged-action
 * executor shipped with the endpoint agent — with a fully injected exec so no
 * live firewall/system is touched:
 *  - guardrail matrix (refuse: block SIEM IP / gateway / loopback / own IP;
 *    kill PID 1 / own PID / own process name; disable root / own account;
 *    isolate without a determinable SIEM IP)
 *  - per-OS command construction (Linux iptables/kill/usermod, Windows
 *    netsh/taskkill/net user), incl. the isolation allowlist + snapshot
 *  - structural validation (unknown actionType, malformed params, expired TTL)
 *  - result reporting shape, and exec-throws -> status 'failed' (never crash)
 *
 * Same standalone style as tests/agent-rootcheck.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createActions,
  ACTION_TYPES,
  isValidIp,
  isSafeName,
  validateStructure,
} = requireCjs("../agent/exsiem-actions.js");

let passed = 0;
let failed = 0;
const failures: string[] = [];

function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// Fake exec that records every command and returns a canned result.
function makeRunner(opts: any = {}) {
  const calls: string[] = [];
  const exec = opts.exec || ((cmd: string) => { calls.push(cmd); return { code: 0, stdout: "ok", stderr: "" }; });
  const runner = createActions({
    platform: opts.platform || "linux",
    exec: (cmd: string, t: number) => { calls.push(cmd); return exec(cmd, t); },
    siemServerIp: opts.siemServerIp === undefined ? "10.0.0.5" : opts.siemServerIp,
    siemServerPort: opts.siemServerPort || 443,
    selfPid: opts.selfPid || 4242,
    selfProcName: opts.selfProcName,
    agentUser: opts.agentUser || "exsiem",
    localIps: opts.localIps || ["10.0.0.99"],
    gatewayIp: opts.gatewayIp || "10.0.0.1",
    snapshotPath: "/tmp/snap.rules",
    log: () => {},
  });
  return { runner, calls };
}

function action(actionType: string, params: any = {}, extra: any = {}) {
  return { id: "a1", actionType, params, reason: "test", ttlSecs: 900, createdAt: new Date().toISOString(), ...extra };
}

// ── Pure helpers ──────────────────────────────────────────────────────────────
section("Pure helpers");
assert(isValidIp("203.0.113.10"), "isValidIp accepts IPv4");
assert(isValidIp("::1") && isValidIp("2001:db8::1"), "isValidIp accepts IPv6");
assert(!isValidIp("999.1.1.1") && !isValidIp("nope"), "isValidIp rejects garbage");
assert(isSafeName("compromised.user") && !isSafeName("bad; rm -rf"), "isSafeName rejects shell metacharacters");
// Argument injection: a name starting with '-' would be parsed as a flag by the
// target tool (usermod --help, pkill -x -<flag>). It must be refused.
assert(!isSafeName("--help") && !isSafeName("-rf"), "isSafeName rejects a leading dash (arg injection)");
assert(isSafeName("MACHINE$") && isSafeName("CORP\\admin"), "isSafeName still allows Windows MACHINE$ / DOMAIN\\user");
assert(ACTION_TYPES.length === 6, "six action types");

// ── Structural validation ──────────────────────────────────────────────────────
section("Structural validation");
assert(validateStructure(action("block_ip", { ip: "203.0.113.9" })).ok, "valid block_ip passes");
assert(!validateStructure(action("bogus_action", {})).ok, "unknown actionType rejected (allowlist)");
assert(!validateStructure(action("block_ip", { ip: "not-an-ip" })).ok, "invalid ip rejected");
assert(!validateStructure(action("kill_process", {})).ok, "kill_process without pid/name rejected");
assert(!validateStructure(action("kill_process", { pid: -3 })).ok, "kill_process negative pid rejected");
{
  const expired = action("block_ip", { ip: "203.0.113.9" }, { ttlSecs: 60, createdAt: new Date(Date.now() - 120_000).toISOString() });
  assert(!validateStructure(expired).ok, "expired-TTL action rejected");

  // Fail-closed: an action with no parseable createdAt cannot be TTL-bounded, so
  // it must be rejected (a missing timestamp used to fall through as un-expired).
  const noStamp = action("block_ip", { ip: "203.0.113.9" }, { createdAt: undefined });
  assert(!validateStructure(noStamp).ok, "action without createdAt rejected (replay cannot be bounded)");
  const badStamp = action("block_ip", { ip: "203.0.113.9" }, { createdAt: "not-a-date" });
  assert(!validateStructure(badStamp).ok, "action with unparseable createdAt rejected");
  // A createdAt far in the future is a bogus/forged timestamp and must be rejected.
  const future = action("block_ip", { ip: "203.0.113.9" }, { createdAt: new Date(Date.now() + 3_600_000).toISOString() });
  assert(!validateStructure(future).ok, "action with future createdAt rejected (bogus timestamp)");
  // An oversized TTL is clamped so it cannot be used to extend the replay window indefinitely.
  const huge = action("block_ip", { ip: "203.0.113.9" }, { ttlSecs: 999999, createdAt: new Date(Date.now() - 7_200_000).toISOString() });
  assert(!validateStructure(huge).ok, "oversized TTL is clamped (2h-old action still expired)");
}

// ── Guardrails ──────────────────────────────────────────────────────────────────
section("Guardrails");
{
  const { runner } = makeRunner();
  assert(runner.execute(action("block_ip", { ip: "10.0.0.5" })).status === "failed", "refuse blocking the SIEM server IP");
  assert(runner.execute(action("block_ip", { ip: "10.0.0.1" })).status === "failed", "refuse blocking the default gateway");
  assert(runner.execute(action("block_ip", { ip: "127.0.0.1" })).status === "failed", "refuse blocking loopback");
  assert(runner.execute(action("block_ip", { ip: "10.0.0.99" })).status === "failed", "refuse blocking own host IP");
  assert(runner.execute(action("block_ip", { ip: "203.0.113.7" })).status === "completed", "allow blocking an external IP");

  assert(runner.execute(action("kill_process", { pid: 1 })).status === "failed", "refuse killing PID 1");
  assert(runner.execute(action("kill_process", { pid: 4242 })).status === "failed", "refuse killing the agent's own PID");
  assert(runner.execute(action("kill_process", { processName: "exsiem-agent" })).status === "failed", "refuse killing the agent's own process by name");
  assert(runner.execute(action("kill_process", { pid: 5555 })).status === "completed", "allow killing an arbitrary PID");
  // Self-DoS: the agent runs as `node exsiem-agent.js`, so a name-based kill of
  // the interpreter would take out the agent (and every other node process).
  {
    const r = makeRunner({ selfProcName: "node" });
    assert(r.runner.execute(action("kill_process", { processName: "node" })).status === "failed", "refuse killing the agent's own interpreter (node)");
    assert(r.runner.execute(action("kill_process", { processName: "node.exe" })).status === "failed", "refuse killing the interpreter by node.exe too");
    assert(r.runner.execute(action("kill_process", { processName: "malware" })).status === "completed", "still allow killing an unrelated process by name");
  }
  // Argument injection: a processName/username starting with '-' is refused at validateStructure.
  assert(!validateStructure(action("kill_process", { processName: "--help" })).ok, "kill_process rejects a flag-like name");
  assert(!validateStructure(action("disable_user", { username: "-rf" })).ok, "disable_user rejects a flag-like username");

  assert(runner.execute(action("disable_user", { username: "root" })).status === "failed", "refuse disabling root");
  assert(runner.execute(action("disable_user", { username: "exsiem" })).status === "failed", "refuse disabling the agent's own account");
  assert(runner.execute(action("disable_user", { username: "attacker" })).status === "completed", "allow disabling a normal user");
}
{
  const { runner } = makeRunner({ siemServerIp: null });
  assert(runner.execute(action("isolate_host")).status === "failed", "refuse isolate when SIEM IP is unknown");
}

// ── Linux command construction ─────────────────────────────────────────────────
section("Linux command construction");
{
  const { runner, calls } = makeRunner({ platform: "linux" });
  runner.execute(action("block_ip", { ip: "203.0.113.7" }));
  assert(calls.some((c) => c === "iptables -I INPUT -s 203.0.113.7 -j DROP"), "block_ip issues iptables INPUT DROP");
  assert(calls.some((c) => c.startsWith("conntrack -D -s 203.0.113.7")), "block_ip drops conntrack entries");
}
{
  const { runner, calls } = makeRunner();
  runner.execute(action("unblock_ip", { ip: "203.0.113.7" }));
  assert(calls.some((c) => c === "iptables -D INPUT -s 203.0.113.7 -j DROP"), "unblock_ip deletes the DROP rule");
}
{
  const { runner, calls } = makeRunner();
  runner.execute(action("kill_process", { pid: 5555 }));
  assert(calls.includes("kill -9 5555"), "kill_process by pid uses kill -9");
  const r2 = makeRunner();
  r2.runner.execute(action("kill_process", { processName: "evil" }));
  assert(r2.calls.includes("pkill -9 -x evil"), "kill_process by name uses pkill -9 -x");
}
{
  const { runner, calls } = makeRunner();
  runner.execute(action("disable_user", { username: "attacker" }));
  assert(calls.includes("usermod -L attacker"), "disable_user locks the account");
  assert(calls.some((c) => c.includes("usermod --expiredate 1 attacker")), "disable_user expires the account");
}
{
  const { runner, calls } = makeRunner();
  runner.execute(action("isolate_host"));
  assert(calls.some((c) => c.startsWith("iptables-save >")), "isolate snapshots the current ruleset first");
  assert(calls.includes("iptables -P INPUT DROP"), "isolate sets default-drop policy");
  assert(calls.some((c) => c === "iptables -A OUTPUT -d 10.0.0.5 -p tcp --dport 443 -j ACCEPT"), "isolate allowlists the SIEM link");
  assert(calls.some((c) => c.includes("--dport 53")), "isolate allowlists DNS");
  assert(calls.some((c) => c.includes("--dport 67") || c.includes("--sport 67")), "isolate allowlists DHCP");
}
{
  const { runner, calls } = makeRunner();
  runner.execute(action("unisolate_host"));
  assert(calls.some((c) => c.startsWith("iptables-restore <")), "unisolate restores the snapshot");
}

// ── Windows command construction ────────────────────────────────────────────────
section("Windows command construction");
{
  const { runner, calls } = makeRunner({ platform: "win32", localIps: ["10.0.0.99"] });
  runner.execute(action("block_ip", { ip: "203.0.113.7" }));
  assert(calls.some((c) => c.includes("netsh advfirewall firewall add rule") && c.includes("action=block") && c.includes("203.0.113.7")), "Windows block_ip adds a netsh block rule");

  const r2 = makeRunner({ platform: "win32" });
  r2.runner.execute(action("kill_process", { pid: 5555 }));
  assert(r2.calls.includes("taskkill /F /PID 5555"), "Windows kill_process by pid uses taskkill /F /PID");

  const r3 = makeRunner({ platform: "win32" });
  r3.runner.execute(action("disable_user", { username: "attacker" }));
  assert(r3.calls.includes("net user attacker /active:no"), "Windows disable_user uses net user /active:no");

  const r4 = makeRunner({ platform: "win32" });
  r4.runner.execute(action("isolate_host"));
  assert(r4.calls.some((c) => c.startsWith("netsh advfirewall export")), "Windows isolate exports current policy");
  assert(r4.calls.some((c) => c.includes("blockinbound,blockoutbound")), "Windows isolate sets block policy");
  assert(r4.calls.some((c) => c.includes("remoteip=10.0.0.5")), "Windows isolate allowlists the SIEM IP");
}

// ── Result shape + robustness ────────────────────────────────────────────────────
section("Result shape + robustness");
{
  const { runner } = makeRunner();
  const out = runner.execute(action("block_ip", { ip: "203.0.113.7" }));
  assert(out.status === "completed", "completed status on success");
  assert(typeof out.result.stdout === "string" && typeof out.result.stderr === "string", "result has stdout/stderr strings");
  assert("exitCode" in out.result && Array.isArray(out.result.commands), "result has exitCode + commands[]");
  assert(typeof out.result.message === "string", "result has a message");
}
{
  // A required command failing (non-zero exit) => failed, no throw.
  const { runner } = makeRunner({ exec: () => { return { code: 2, stdout: "", stderr: "iptables: permission denied" }; } });
  const out = runner.execute(action("block_ip", { ip: "203.0.113.7" }));
  assert(out.status === "failed" && out.result.exitCode === 2, "non-zero exit on required command => failed");
}
{
  // exec throwing must not crash — it reports failed.
  const { runner } = makeRunner({ exec: () => { throw new Error("boom"); } });
  const out = runner.execute(action("block_ip", { ip: "203.0.113.7" }));
  assert(out.status === "failed", "exec throw => status failed, never crash");
}
{
  const { runner } = makeRunner();
  const out = runner.execute(action("totally_unknown", {}));
  assert(out.status === "failed", "unknown actionType => failed via execute (allowlist)");
}

// ── Summary ──────────────────────────────────────────────────────────────────
console.log(`\n═══════════════════════════════════════════════════`);
console.log(`  Active Response agent tests: ${passed} passed, ${failed} failed`);
console.log(`═══════════════════════════════════════════════════`);
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("\n✅ All active-response agent tests passed!");
process.exit(0);
