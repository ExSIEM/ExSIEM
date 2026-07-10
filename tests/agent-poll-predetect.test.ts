/**
 * Tier 1 quick win — the 4 poll monitors (kernel-module / firewall / DNS /
 * cryptominer) + rootcheck are wired into on-device pre-detection.
 *
 * The modules keep their "emit only their own source" contract (unchanged unit
 * tests); the wiring lives at the agent's emit seam via feedPollDetection, which
 * routes each event's message through evalLog (log-target rules) and — for the
 * cryptominer stream only — the process through evalProcess.
 *
 * This proves the DETECTION behavior against the REAL pre-detection engine (an
 * operator log rule fires on a synthesized kernel/DNS/firewall message; a process
 * rule fires on a miner cmdline), plus the agent + server wiring invariants.
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { createRequire } from "module";

const __dirname = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { createPreDetect } = require(join(__dirname, "..", "agent", "exsiem-predetect.js"));

const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Operator rules an admin might push: match a known-bad kernel module, a C2
// domain, a firewall-disable message, and a miner cmdline. These are exactly the
// streams the 4 poll monitors now feed.
const RULES = [
  { id: "op-rootkit-mod", name: "Known rootkit module", severity: "critical", target: "log",
    match: { any: [{ field: "line", regex: "diamorphine|evilmod\\.ko", nocase: true }] } },
  { id: "op-c2-domain", name: "Known C2 domain", severity: "high", target: "log",
    match: { any: [{ field: "line", regex: "evil-c2-x9\\.example", nocase: true }] } },
  { id: "op-fw-disabled", name: "Host firewall disabled", severity: "high", target: "log",
    match: { any: [{ field: "line", regex: "firewall.*(disabled|stopped)", nocase: true }] } },
  { id: "op-xmrig", name: "XMRig miner", severity: "high", target: "process", mitre: "T1496",
    match: { any: [{ field: "cmd", regex: "xmrig", nocase: true }] } },
];

const pd = createPreDetect({ log: () => {} });
const loadRes = pd.load({ rules: RULES });

console.log("\n=== pre-detection engine loads operator rules ===");
ok(loadRes && (loadRes.loaded ?? loadRes.ruleCount ?? 0) >= 0, "load() accepted the operator rule set");

// Mirror feedPollDetection: evalLog on message for all; evalProcess for miners.
function feed(ev: any, sourceTag: string): any[] {
  const out: any[] = [];
  if (ev.message) out.push(...pd.evalLog({ line: String(ev.message), source: sourceTag }));
  if (sourceTag === "cryptominer" && ev.metadata) {
    const md = ev.metadata;
    if (md.exe || md.cmd || md.name) {
      out.push(...pd.evalProcess({ pid: md.pid, cmd: md.cmd || md.name || "", exe: md.exe, user: md.user }));
    }
  }
  return out;
}

console.log("\n=== log-target rules fire on kernel/DNS/firewall streams ===");
{
  // kmod event (as exsiem-kmod emits): message carries the module name.
  const kmodEv = { message: "kernel: module loaded: evilmod.ko (out-of-tree, tainted) [T1014]", source: "kernel", category: "kernel", level: "error" };
  const kd = feed(kmodEv, "kernel");
  ok(kd.length === 1, "kernel-module message fires the rootkit-module rule");
  ok(kd[0]?.source === "pre-detection" && kd[0]?.category === "detection", "detection has source 'pre-detection' + category 'detection'");

  // dnsmon event: message carries the flagged domain.
  const dnsEv = { message: "dns: new domain flagged (blocklist): login.evil-c2-x9.example", source: "dns", category: "dns", level: "warning" };
  ok(feed(dnsEv, "dns").length === 1, "DNS message fires the C2-domain rule");

  // fwmon event: message carries the firewall state change.
  const fwEv = { message: "firewall: host firewall disabled (ufw inactive)", source: "firewall", category: "firewall", level: "error" };
  ok(feed(fwEv, "firewall").length === 1, "firewall message fires the firewall-disabled rule");

  // A benign kernel message matches nothing.
  ok(feed({ message: "kernel: module loaded: nvidia.ko (signed)", source: "kernel" }, "kernel").length === 0,
    "a benign module load fires no rule (low noise preserved)");
}

console.log("\n=== process-target rule fires on the cryptominer stream ===");
{
  const mineEv = {
    message: "Possible cryptomining [T1496]: pid 4242 — matches miner signature 'xmrig'",
    source: "cryptominer", category: "cryptominer", level: "warning",
    metadata: { pid: 4242, name: "xmrig", cmd: "/tmp/xmrig --pool pool.minexmr.com:4444 -u wallet", exe: "/tmp/xmrig" },
  };
  const md = feed(mineEv, "cryptominer");
  ok(md.some(d => d.category === "detection"), "cryptominer process cmdline fires the miner PROCESS rule");
  // The kernel/dns/fw streams must NOT run the process branch (no misfeed).
  ok(feed({ message: "kernel: module loaded: xmrig-lookalike.ko", source: "kernel", metadata: { name: "xmrig-lookalike.ko" } }, "kernel").length === 0,
    "non-cryptominer streams do NOT run process rules (metadata.name is not a process there)");
}

console.log("\n=== feedback-loop guard ===");
{
  ok(pd.evalLog({ line: "Pre-detection: something", source: "pre-detection" }).length === 0,
    "evalLog never re-ingests its own 'pre-detection' output");
}

console.log("\n=== agent wiring invariants (exsiem-agent.js) ===");
{
  const agent = read("agent/exsiem-agent.js");
  ok(/function feedPollDetection\(ev, sourceTag\)/.test(agent), "feedPollDetection helper defined");
  ok(/if \(config\.enableLocalDetection === false\) return|!config\.enableLocalDetection/.test(agent),
    "feedPollDetection gated on enableLocalDetection");
  ok(/emit: \(ev\) => \{ enqueue\(ev\); feedPollDetection\(ev, "firewall"\); \}/.test(agent), "firewall monitor feeds pre-detection");
  ok(/emit: \(ev\) => \{ enqueue\(ev\); feedPollDetection\(ev, "kernel"\); \}/.test(agent), "kernel monitor feeds pre-detection");
  ok(/emit: \(ev\) => \{ enqueue\(ev\); feedPollDetection\(ev, "dns"\); \}/.test(agent), "DNS monitor feeds pre-detection");
  ok(/emit: \(ev\) => \{ enqueue\(ev\); feedPollDetection\(ev, "cryptominer"\); \}/.test(agent), "cryptominer monitor feeds pre-detection");
  ok(/feedPollDetection\(ev, "rootcheck"\)/.test(agent), "rootcheck findings feed pre-detection");
  ok(/sourceTag === "cryptominer"/.test(agent), "only the cryptominer stream runs the process branch");
}

console.log("\n=== server wiring invariants (agentDetectionAlerts.ts) ===");
{
  const sda = read("server/agentDetectionAlerts.ts");
  ok(/"rootcheck",/.test(sda), "rootcheck added to AGENT_DETECTION_CATEGORIES (findings now promote to alerts)");
  ok(/case "rootcheck":\s*\n\s*return "intrusion"/.test(sda), "rootcheck maps to the intrusion alert category");
  ok(/case "rootcheck":\s*\n\s*return "Rootkit \/ host-integrity anomaly"/.test(sda), "rootcheck has a human label");
}

console.log(`\n=== agent-poll-predetect: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Kernel/firewall/DNS/cryptominer/rootcheck streams now fire on-device detection rules.");
process.exit(0);
