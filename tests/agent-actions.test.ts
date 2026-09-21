/**
 * Agent Active Response Tests
 *
 * Exercises agent/exsiem-actions.js — the server-commanded privileged-action
 * executor shipped with the endpoint agent — with a fully injected exec and fs
 * so no live firewall/system is touched:
 *  - guardrail matrix (refuse: block SIEM IP / gateway / loopback / own IP;
 *    kill PID 1 / own PID / own process name; disable root / own account;
 *    isolate without a determinable SIEM IP)
 *  - NO SHELL: every command is an argv array, so the name the guard compared
 *    is the name the tool receives. A backslash used to pass the name regex,
 *    pass the protected-name compare, and then be stripped by /bin/sh: "ro\ot"
 *    locked root, "no\de" killed the agent's own interpreter.
 *  - per-OS command construction (Linux iptables/ip6tables/kill/usermod,
 *    Windows netsh/taskkill/net user), incl. the isolation allowlist + snapshot
 *  - isolate_host is idempotent and never overwrites the pre-isolation
 *    snapshot (a second isolate used to capture the isolation ruleset itself,
 *    so unisolate then "restored" isolation); unisolate removes the snapshot
 *  - Linux isolation and block_ip cover BOTH address families, and degrade to
 *    IPv4 with the result saying so when ip6tables is absent
 *  - structural validation (unknown actionType, malformed params, expired TTL)
 *  - result reporting shape, and exec-throws -> status 'failed' (never crash)
 *
 * Same standalone style as tests/agent-rootcheck.test.ts.
 */

import { createRequire } from "module";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const requireCjs = createRequire(import.meta.url);
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const {
  createActions,
  ACTION_TYPES,
  isValidIp,
  isSafeName,
  ipv6SnapshotPath,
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

type Argv = { file: string; args: string[]; input?: string };

// Fake exec that records every argv and returns a canned result, plus an
// in-memory fs for the isolation snapshots. `calls` is the argv joined with
// spaces — readable to assert on, and only ever DERIVED from the argv.
function makeRunner(opts: any = {}) {
  const calls: string[] = [];
  const argv: Argv[] = [];
  const files = new Map<string, string>(opts.files || []);
  const fs = {
    existsSync: (p: string) => files.has(p),
    writeFileSync: (p: string, b: any) => { files.set(p, String(b)); },
    readFileSync: (p: string) => { if (!files.has(p)) { const e: any = new Error(`ENOENT ${p}`); e.code = "ENOENT"; throw e; } return files.get(p)!; },
    rmSync: (p: string) => { files.delete(p); },
  };
  const platform = opts.platform || "linux";
  const exec = opts.exec || ((file: string, args: string[]) => {
    if (file.endsWith("-save")) return { code: 0, stdout: `# ${file} snapshot\n*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n`, stderr: "" };
    // netsh writes its export itself; mirror that so the marker logic is exercised.
    if (file === "netsh" && args[1] === "export") files.set(args[2], "wfw-export");
    return { code: 0, stdout: "ok", stderr: "" };
  });
  const runner = createActions({
    platform,
    exec: (file: string, args: string[], o: any) => { calls.push([file, ...args].join(" ")); argv.push({ file, args, input: o && o.input }); return exec(file, args, o); },
    fs,
    siemServerIp: opts.siemServerIp === undefined ? "10.0.0.5" : opts.siemServerIp,
    siemServerPort: opts.siemServerPort || 443,
    selfPid: opts.selfPid || 4242,
    selfProcName: opts.selfProcName,
    agentUser: opts.agentUser || "exsiem",
    localIps: opts.localIps || ["10.0.0.99"],
    gatewayIp: opts.gatewayIp || "10.0.0.1",
    snapshotPath: opts.snapshotPath || (platform === "win32" ? "C:\\ProgramData\\snap.wfw" : "/tmp/snap.rules"),
    log: () => {},
  });
  return { runner, calls, argv, files };
}

function action(actionType: string, params: any = {}, extra: any = {}) {
  return { id: "a1", actionType, params, reason: "test", ttlSecs: 900, createdAt: new Date().toISOString(), ...extra };
}

const SNAP = "/tmp/snap.rules";
const SNAP6 = "/tmp/snap.v6.rules";

// ── Pure helpers ──────────────────────────────────────────────────────────────
section("Pure helpers");
assert(isValidIp("203.0.113.10"), "isValidIp accepts IPv4");
assert(isValidIp("::1") && isValidIp("2001:db8::1"), "isValidIp accepts IPv6");
assert(!isValidIp("999.1.1.1") && !isValidIp("nope"), "isValidIp rejects garbage");
assert(isSafeName("compromised.user") && !isSafeName("bad; rm -rf"), "isSafeName rejects shell metacharacters");
// Argument injection: a name starting with '-' would be parsed as a flag by the
// target tool (usermod --help, pkill -x -<flag>). It must be refused.
assert(!isSafeName("--help") && !isSafeName("-rf"), "isSafeName rejects a leading dash (arg injection)");
assert(isSafeName("MACHINE$") && isSafeName("svc@corp.example"), "isSafeName still allows Windows MACHINE$ and user@domain");
// A backslash is not a character in any account or process name this agent
// acts on, and it WAS the way past the guardrails: "ro\ot" is not "root" to
// the compare, and was "root" to /bin/sh.
assert(!isSafeName("ro\\ot") && !isSafeName("no\\de") && !isSafeName("CORP\\admin"),
  "isSafeName rejects a backslash anywhere (the shell-stripping bypass of PROTECTED_USERS / the self-process guard)");
assert(!isSafeName("root$IFS") && !isSafeName("a$b$") && !isSafeName("root "), "isSafeName rejects mid-string $, whitespace");
assert(ACTION_TYPES.length === 6, "six action types");
assert(typeof ipv6SnapshotPath === "function"
  && ipv6SnapshotPath("/x/agent-isolation-snapshot.rules") === "/x/agent-isolation-snapshot.v6.rules" && ipv6SnapshotPath("/x/snap") === "/x/snap.v6",
  "the IPv6 snapshot sits beside the IPv4 one");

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
  assert(runner.execute(action("block_ip", { ip: "::1" })).status === "failed", "refuse blocking IPv6 loopback");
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
  assert(runner.execute(action("disable_user", { username: "Administrator" })).status === "failed", "refuse disabling Administrator (case-insensitively)");
  assert(runner.execute(action("disable_user", { username: "exsiem" })).status === "failed", "refuse disabling the agent's own account");
  assert(runner.execute(action("disable_user", { username: "attacker" })).status === "completed", "allow disabling a normal user");
}
{
  const { runner } = makeRunner({ siemServerIp: null });
  assert(runner.execute(action("isolate_host")).status === "failed", "refuse isolate when SIEM IP is unknown");
}

// ── No shell, ever ────────────────────────────────────────────────────────────
section("No shell: the name the guard compared is the name the tool receives");
{
  const src = readFileSync(join(ROOT, "agent", "exsiem-actions.js"), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/[^\n]*/g, "$1");
  assert(!/\bexecSync\b/.test(src) && !/\bexec\s*\(\s*`/.test(src) && !/shell:\s*true/.test(src),
    "exsiem-actions.js never builds a shell command string (no execSync, no shell:true)");
  assert(/\bexecFileSync\b/.test(src), "…it spawns an argv through execFileSync");

  // "ro\ot" passes a naive charset, is not "root" to a string compare, and
  // WAS "root" once /bin/sh stripped the backslash. Refused before any exec.
  const r = makeRunner({ selfProcName: "node" });
  const u = r.runner.execute(action("disable_user", { username: "ro\\ot" }));
  assert(u.status === "failed" && r.argv.length === 0, "disable_user 'ro\\ot' is refused with NOTHING executed (it used to lock root)");
  const k = r.runner.execute(action("kill_process", { processName: "no\\de" }));
  assert(k.status === "failed" && r.argv.length === 0, "kill_process 'no\\de' is refused with NOTHING executed (it used to pkill the agent's interpreter)");

  // What does run, runs as argv: one file, an array of arguments, no string.
  r.runner.execute(action("disable_user", { username: "attacker" }));
  r.runner.execute(action("kill_process", { processName: "evil" }));
  r.runner.execute(action("block_ip", { ip: "203.0.113.7" }));
  assert(r.argv.length > 0 && r.argv.every((a) => typeof a.file === "string" && Array.isArray(a.args) && a.args.every((x) => typeof x === "string")),
    "every exec call is (file, string[]) — there is no command string for a shell to re-parse");
  assert(r.argv.some((a) => a.file === "usermod" && JSON.stringify(a.args) === JSON.stringify(["-L", "attacker"])),
    "usermod receives ['-L', 'attacker'] — exactly the string PROTECTED_USERS was checked against");
  assert(r.argv.some((a) => a.file === "pkill" && JSON.stringify(a.args) === JSON.stringify(["-9", "-x", "evil"])),
    "pkill receives ['-9', '-x', 'evil'] — exactly the string the self-process guard was checked against");
  assert(!r.argv.some((a) => a.file.includes(" ") || a.file === "sh" || a.file === "cmd" || a.file === "cmd.exe" || a.file.endsWith("/sh")),
    "no exec call goes to sh/cmd");
}

// ── Linux command construction ─────────────────────────────────────────────────
section("Linux command construction");
{
  const { runner, calls } = makeRunner({ platform: "linux" });
  runner.execute(action("block_ip", { ip: "203.0.113.7" }));
  assert(calls.some((c) => c === "iptables -I INPUT -s 203.0.113.7 -j DROP"), "block_ip issues iptables INPUT DROP");
  assert(calls.some((c) => c.startsWith("conntrack -D -s 203.0.113.7")), "block_ip drops conntrack entries");
  assert(!calls.some((c) => c.startsWith("ip6tables")), "an IPv4 block never touches ip6tables");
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
  const { runner, calls, files, argv } = makeRunner();
  const out = runner.execute(action("isolate_host"));
  assert(out.status === "completed", "isolate completes");
  assert(calls[0] === "iptables-save" && files.get(SNAP)?.includes("iptables-save snapshot"),
    "isolate snapshots the current ruleset FIRST — iptables-save's stdout is written to the snapshot file (no shell redirect)");
  assert(calls.includes("iptables -P INPUT DROP"), "isolate sets default-drop policy");
  assert(calls.some((c) => c === "iptables -A OUTPUT -d 10.0.0.5 -p tcp --dport 443 -j ACCEPT"), "isolate allowlists the SIEM link");
  assert(calls.some((c) => c.includes("--dport 53")), "isolate allowlists DNS");
  assert(calls.some((c) => c.includes("--dport 67") || c.includes("--sport 67")), "isolate allowlists DHCP");
  assert(out.result.commands.some((c: string) => c === `iptables-save > ${SNAP}`) && out.result.commands.every((c: any) => typeof c === "string"),
    "the reported commands stay human-readable strings");
  assert(argv.every((a) => a.file !== "iptables-save" || a.args.length === 0), "iptables-save is called with no arguments");
}
{
  const { runner, calls, argv, files } = makeRunner({ files: [[SNAP, "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -s 10.1.1.1 -j DROP\nCOMMIT\n"]] });
  const out = runner.execute(action("unisolate_host"));
  assert(out.status === "completed" && calls[0] === "iptables-restore", "unisolate restores the snapshot");
  assert(argv[0]?.input === "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -s 10.1.1.1 -j DROP\nCOMMIT\n",
    "…by feeding the snapshot file to iptables-restore's stdin (no shell redirect)");
  assert(!files.has(SNAP), "…and removes the snapshot, so the next isolate takes a fresh one");
}

// ── Isolation is idempotent and never overwrites the snapshot ─────────────────
section("isolate_host is idempotent; the pre-isolation snapshot is written once");
{
  let saveOutput = "PRE-ISOLATION RULESET";
  const { runner, calls, files } = makeRunner({
    exec: (file: string) => ({ code: 0, stdout: file.endsWith("-save") ? saveOutput : "", stderr: "" }),
  });
  const first = runner.execute(action("isolate_host"));
  assert(first.status === "completed" && files.get(SNAP) === "PRE-ISOLATION RULESET", "first isolate snapshots the pre-isolation ruleset");
  assert(!first.result.alreadyIsolated, "…and does not claim the host was already isolated");

  // Now the ruleset iptables-save would return IS the isolation. A second
  // isolate must not capture it as "what to restore".
  saveOutput = "THE ISOLATION RULESET ITSELF";
  calls.length = 0;
  const second = runner.execute(action("isolate_host"));
  assert(second.status === "completed", "a second isolate while isolated completes");
  assert(files.get(SNAP) === "PRE-ISOLATION RULESET",
    "THE DEFECT: the snapshot is NOT overwritten — it still holds the pre-isolation ruleset");
  assert(!calls.includes("iptables-save") && !calls.includes("ip6tables-save"),
    "…no snapshot is taken at all (the marker is present)");
  assert(calls.includes("iptables -P INPUT DROP") && calls.some((c) => c.includes("-d 10.0.0.5")),
    "…but the isolation ruleset is re-applied, so a host whose rules were flushed since is isolated again");
  assert(second.result.alreadyIsolated === true && /already isolated/.test(second.result.message) && /snapshot .* was kept/.test(second.result.message),
    "…and the result SAYS the host was already isolated and the snapshot kept");

  // unisolate then restores the real pre-isolation state, not isolation.
  const { argv, files: f2, runner: r2 } = (() => {
    const m = makeRunner({ files: [[SNAP, files.get(SNAP)!], [SNAP6, files.get(SNAP6)!]] });
    return { argv: m.argv, files: m.files, runner: m.runner };
  })();
  const un = r2.execute(action("unisolate_host"));
  assert(un.status === "completed" && argv.find((a) => a.file === "iptables-restore")?.input === "PRE-ISOLATION RULESET",
    "unisolate restores the PRE-isolation ruleset");
  assert(!f2.has(SNAP) && !f2.has(SNAP6), "…and both snapshots are gone afterwards");
  const again = r2.execute(action("unisolate_host"));
  assert(again.status === "failed" && /not isolated/.test(again.result.message) && argv.filter((a) => a.file === "iptables-restore").length === 1,
    "a second unisolate is an explicit failure ('not isolated by this agent'), never a restore of nothing");
}
{
  // Windows: the .wfw export is the marker, and our own rules are not stacked.
  const { runner, calls, files } = makeRunner({ platform: "win32" });
  runner.execute(action("isolate_host"));
  const exportsAfterFirst = calls.filter((c) => c.startsWith("netsh advfirewall export")).length;
  files.set("C:\\ProgramData\\snap.wfw", "ORIGINAL POLICY");
  calls.length = 0;
  const second = runner.execute(action("isolate_host"));
  assert(exportsAfterFirst === 1 && !calls.some((c) => c.startsWith("netsh advfirewall export")) && files.get("C:\\ProgramData\\snap.wfw") === "ORIGINAL POLICY",
    "Windows: a second isolate does not re-export over the pre-isolation policy");
  assert(calls.some((c) => c.includes("delete rule") && c.includes("ExSIEM Isolate SIEM")) && calls.some((c) => c.includes("add rule") && c.includes("ExSIEM Isolate SIEM")),
    "Windows: a re-isolate deletes and re-adds its own rules rather than stacking duplicates");
  assert(second.result.alreadyIsolated === true, "Windows: the result says the host was already isolated");
  calls.length = 0;
  const un = runner.execute(action("unisolate_host"));
  assert(un.status === "completed" && calls.some((c) => c.startsWith("netsh advfirewall import")) && !files.has("C:\\ProgramData\\snap.wfw"),
    "Windows: unisolate imports the policy and removes the export");
}

// ── Both address families ─────────────────────────────────────────────────────
section("Linux: IPv6 is not an afterthought");
{
  const { runner, calls } = makeRunner();
  const out = runner.execute(action("block_ip", { ip: "2001:db8::1" }));
  assert(out.status === "completed", "block_ip of an IPv6 address completes");
  assert(calls.includes("ip6tables -I INPUT -s 2001:db8::1 -j DROP") && calls.includes("ip6tables -I OUTPUT -d 2001:db8::1 -j DROP"),
    "…through ip6tables (iptables rejects an IPv6 address outright, so this used to fail every time)");
  assert(calls.includes("conntrack -D -f ipv6 -s 2001:db8::1"), "…and conntrack is told the family");
  assert(!calls.some((c) => c.startsWith("iptables ")), "…never through iptables");
  calls.length = 0;
  runner.execute(action("unblock_ip", { ip: "2001:db8::1" }));
  assert(calls.includes("ip6tables -D INPUT -s 2001:db8::1 -j DROP"), "unblock_ip of an IPv6 address deletes the ip6tables rule");
}
{
  const { runner, calls, files } = makeRunner();
  const out = runner.execute(action("isolate_host"));
  assert(out.status === "completed" && !out.result.warnings, "dual-stack isolate completes with no warnings when both tools exist");
  assert(calls.includes("iptables-save") && calls.includes("ip6tables-save") && files.has(SNAP) && files.has(SNAP6),
    "both rulesets are snapshotted, each to its own file");
  assert(calls.includes("ip6tables -P INPUT DROP") && calls.includes("ip6tables -P OUTPUT DROP") && calls.includes("ip6tables -F"),
    "THE DEFECT: IPv6 is default-dropped too — an 'isolated' dual-stack host used to keep full IPv6 connectivity");
  assert(calls.includes("ip6tables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT") && calls.includes("ip6tables -A OUTPUT -o lo -j ACCEPT"),
    "…with loopback and established flows allowed on IPv6 as on IPv4");
  assert(calls.includes("iptables -A OUTPUT -d 10.0.0.5 -p tcp --dport 443 -j ACCEPT") && !calls.some((c) => c.startsWith("ip6tables") && c.includes("10.0.0.5")),
    "the SIEM allow rule goes in the SIEM address's own family only (an IPv4 address in ip6tables is an error)");
  assert(calls.some((c) => c.startsWith("ip6tables") && c.includes("icmpv6") && c.includes("neighbour-solicitation")),
    "IPv6 neighbour discovery is allowed, or the link is dead even for the allowlisted SIEM");
  assert(calls.includes("ip6tables -A OUTPUT -p udp --dport 53 -j ACCEPT") && calls.some((c) => c.startsWith("ip6tables") && c.includes("--dport 547")),
    "DNS and DHCPv6 are allowed on IPv6");

  calls.length = 0;
  const { runner: r2, argv, files: f2 } = makeRunner({ files: [[SNAP, "V4"], [SNAP6, "V6"]] });
  const un = r2.execute(action("unisolate_host"));
  assert(un.status === "completed" && argv.find((a) => a.file === "iptables-restore")?.input === "V4" && argv.find((a) => a.file === "ip6tables-restore")?.input === "V6",
    "unisolate restores both families from their own snapshots");
  assert(!f2.has(SNAP) && !f2.has(SNAP6), "…and removes both snapshots");
}
{
  // A SIEM reachable over IPv6: the allow rule lands in ip6tables, not iptables.
  const { runner, calls } = makeRunner({ siemServerIp: "2001:db8::5", localIps: ["2001:db8::99"] });
  runner.execute(action("isolate_host"));
  assert(calls.includes("ip6tables -A OUTPUT -d 2001:db8::5 -p tcp --dport 443 -j ACCEPT") && calls.includes("ip6tables -A INPUT -s 2001:db8::5 -j ACCEPT"),
    "an IPv6 SIEM is allowlisted in ip6tables");
  assert(!calls.some((c) => c.startsWith("iptables") && c.includes("2001:db8::5")), "…and not in iptables");
}
{
  // No ip6tables on the box: isolate IPv4, and SAY that IPv6 is not filtered.
  const missing = (file: string) => file.startsWith("ip6tables");
  const { runner, calls, files } = makeRunner({
    exec: (file: string) => missing(file)
      ? { code: 127, stdout: "", stderr: `spawn ${file} ENOENT`, missing: true }
      : { code: 0, stdout: file.endsWith("-save") ? "V4 RULES" : "", stderr: "" },
  });
  const out = runner.execute(action("isolate_host"));
  assert(out.status === "completed", "without ip6tables the isolate still completes (IPv4 is isolated)");
  assert(calls.includes("iptables -P INPUT DROP") && files.get(SNAP) === "V4 RULES", "…IPv4 fully applied and snapshotted");
  assert(calls.filter((c) => c.startsWith("ip6tables")).length === 1 && !files.has(SNAP6),
    "…IPv6 is abandoned at the first missing binary, and no IPv6 snapshot is written");
  assert(Array.isArray(out.result.warnings) && out.result.warnings.length === 1 && /IPv6 traffic is NOT filtered/.test(out.result.message),
    "…and the result says, in its message, that IPv6 traffic is NOT filtered — an honest partial, not a silent one");

  calls.length = 0;
  const un = runner.execute(action("unisolate_host"));
  assert(un.status === "completed" && !calls.includes("ip6tables-restore") && /no IPv6 snapshot/.test(un.result.message),
    "unisolate after an IPv4-only isolate restores IPv4 and says IPv6 was never touched");

  const b6 = runner.execute(action("block_ip", { ip: "2001:db8::1" }));
  assert(b6.status === "failed" && /ip6tables/.test(b6.result.message),
    "block_ip of an IPv6 address without ip6tables FAILS and names the tool — it does not pretend the block took");
}

// ── Windows command construction ────────────────────────────────────────────────
section("Windows command construction");
{
  const { runner, calls, argv } = makeRunner({ platform: "win32", localIps: ["10.0.0.99"] });
  runner.execute(action("block_ip", { ip: "203.0.113.7" }));
  assert(calls.some((c) => c.includes("netsh advfirewall firewall add rule") && c.includes("action=block") && c.includes("203.0.113.7")), "Windows block_ip adds a netsh block rule");
  assert(argv.some((a) => a.file === "netsh" && a.args.includes("name=ExSIEM Block 203.0.113.7") && a.args.includes("remoteip=203.0.113.7")),
    "…with the rule name as ONE argv element (no shell quoting to get wrong)");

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
  // A snapshot that cannot be written is a failed isolate, not an isolate with no way back.
  const r = createActions({
    platform: "linux", siemServerIp: "10.0.0.5", localIps: [], snapshotPath: "/tmp/ro/snap.rules", log: () => {},
    exec: () => ({ code: 0, stdout: "rules", stderr: "" }),
    fs: { existsSync: () => false, writeFileSync: () => { throw new Error("EROFS"); }, readFileSync: () => "", rmSync: () => {} },
  });
  const out = r.execute(action("isolate_host"));
  assert(out.status === "failed" && /iptables-save/.test(out.result.message) && /EROFS/.test(out.result.stderr),
    "an unwritable snapshot fails the isolate (the snapshot step is required) and says why");
}
{
  const { runner } = makeRunner();
  const out = runner.execute(action("totally_unknown", {}));
  assert(out.status === "failed", "unknown actionType => failed via execute (allowlist)");
}

// The isolation snapshot doubles as the "isolated by this agent" marker, so the
// core must place it beside the agent (INSTALL_DIR), not under process.cwd():
// a service started from / and an operator running the agent from its install
// dir would otherwise disagree about whether the host is isolated.
{
  const { readFileSync } = await import("fs");
  const { fileURLToPath } = await import("url");
  const { dirname, join } = await import("path");
  const core = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "agent", "exsiem-agent.js"), "utf8");
  const runner = core.slice(core.indexOf("function makeActionRunner()"), core.indexOf("function makeActionRunner()") + 900);
  assert(/snapshotPath: path\.join\(INSTALL_DIR,/.test(runner) && !/snapshotPath: path\.join\(process\.cwd\(\)/.test(runner),
    "makeActionRunner places the isolation snapshot under INSTALL_DIR, not the process working directory");
}

// ── Summary ──────────────────────────────────────────────────────────────────
console.log(`\n═══════════════════════════════════════════════════`);
console.log(`  Active Response agent tests: ${passed} passed, ${failed} failed`);
console.log(`═══════════════════════════════════════════════════`);
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("\n✅ All active-response agent tests passed!");
process.exit(0);
