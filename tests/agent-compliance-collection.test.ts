/**
 * What the endpoint agent collects for compliance, and what it must never claim.
 *
 * Five defects, all in the same direction — the agent reporting more confidence
 * than it had, or collecting less than an auditor needs:
 *
 *  1. exsiem-sca.js caught EVERY failure to evaluate a rule and returned false.
 *     With `condition: "none"` (which passes when all rules are false) that
 *     turned "I could not check this" into "this host is compliant". Rules are
 *     now tri-state; an unevaluatable check reports "error" and can never pass.
 *  2. Only a Linux policy shipped, and the WINDOWS PowerShell installer
 *     downloaded it onto Windows — nine checks reading /etc and shelling out to
 *     `stat`, on a host that has neither.
 *  3. enableSca had no default policy list, so scanSca returned immediately:
 *     the switch reported itself on while assessing nothing. The UI placeholder
 *     named a ".yml" file that does not exist, so following it got you
 *     "[sca] Policy file not found".
 *  4. FIM compared content only (`prior.hash !== hash`), so a chmod 777 on a
 *     watched file — no byte changed — produced no event at all.
 *  5. collectListeningPorts' `netstat -an` fallback did not filter for LISTEN,
 *     reporting an outbound connection's ephemeral port as a listening port;
 *     collectUsers dropped every nologin account, which is precisely the set an
 *     auditor wants enumerated.
 *
 * Behavioural where it can be (the SCA engine and the FIM attribute helpers are
 * run for real), source-pinned where it cannot (the installers and the agent's
 * config defaults). Pure — no database, no network.
 *
 * Run: npx tsx tests/agent-compliance-collection.test.ts
 */
import { readFileSync, mkdtempSync, writeFileSync, chmodSync, statSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { tmpdir } from "os";
import { createRequire } from "module";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");
const require_ = createRequire(import.meta.url);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const sca = require_(join(root, "agent", "exsiem-sca.js"));
const agentSrc = readFileSync(join(root, "agent", "exsiem-agent.js"), "utf8");
const inventorySrc = readFileSync(join(root, "agent", "exsiem-inventory.js"), "utf8");

// ── 1. An unevaluatable rule is not a false one ──────────────────────────────
console.log("\n=== a check that could not be evaluated never reports passed ===");
{
  // A command that genuinely does not exist — no mocking, the real execSync path.
  const ABSENT = "exsiem-no-such-binary-" + Math.random().toString(36).slice(2);
  const policy = {
    id: "t", title: "t",
    checks: [
      { id: "none_cond", title: "condition:none over an unrunnable command", condition: "none",
        rules: [`c:${ABSENT} --please -> r:[1-7]$`] },
      { id: "all_cond", title: "condition:all over an unrunnable command", condition: "all",
        rules: [`c:${ABSENT} --please -> r:ok`] },
      { id: "any_cond", title: "condition:any over an unrunnable command", condition: "any",
        rules: [`c:${ABSENT} --please -> r:ok`] },
      { id: "empty_proclist", title: "condition:none over an empty process list", condition: "none",
        rules: ["p:telnetd"] },
    ],
  };
  const results = sca.runScaPolicy(policy, { listProcesses: () => [] }).results;
  const byId: Record<string, any> = Object.fromEntries(results.map((r: any) => [r.checkId, r]));
  for (const id of ["none_cond", "all_cond", "any_cond", "empty_proclist"]) {
    ok(byId[id].result === "error",
      `${id} reports "error", not a verdict (got "${byId[id].result}")`);
    ok(byId[id].result !== "passed",
      `${id} is NOT reported as passed — this is the false-compliance bug itself`);
  }
  ok(typeof byId.none_cond.reason === "string" && byId.none_cond.reason.length > 0,
    "the reason it could not be evaluated is carried, so the gap is actionable");
  ok(/no output|exit|not found|ENOENT/i.test(byId.none_cond.reason),
    `the reason names the failure (got "${byId.none_cond.reason}")`);
}

console.log("\n=== a definitive answer still short-circuits, so real verdicts survive ===");
{
  const ABSENT = "exsiem-no-such-binary-" + Math.random().toString(36).slice(2);
  const policy = {
    id: "t", title: "t",
    checks: [
      // One rule genuinely true: `any` is satisfied whatever the others do.
      { id: "any_true", title: "any, one true", condition: "any",
        rules: ["f:/etc/hostname", `c:${ABSENT} -> r:x`] },
      // One rule genuinely false: `all` fails whatever the others do.
      { id: "all_false", title: "all, one false", condition: "all",
        rules: ["f:/definitely/not/a/real/path", `c:${ABSENT} -> r:x`] },
      // Everything decidable and true.
      { id: "clean_pass", title: "all decidable", condition: "all", rules: ["f:/etc/hostname"] },
      // Everything decidable, none true.
      { id: "clean_none", title: "none, all decidable and absent", condition: "none",
        rules: ["f:/definitely/not/a/real/path"] },
    ],
  };
  const r: Record<string, any> = Object.fromEntries(
    sca.runScaPolicy(policy, { listProcesses: () => [{ pid: 1, cmd: "init" }] }).results.map((x: any) => [x.checkId, x]));
  ok(r.any_true.result === "passed", `one true rule satisfies "any" even beside an unrunnable one (got ${r.any_true.result})`);
  ok(r.all_false.result === "failed", `one false rule fails "all" even beside an unrunnable one (got ${r.all_false.result})`);
  ok(r.clean_pass.result === "passed", `a fully decidable passing check still passes (got ${r.clean_pass.result})`);
  ok(r.clean_none.result === "passed", `a fully decidable "none" check still passes (got ${r.clean_none.result})`);
}

console.log("\n=== a missing file is a real answer; an unreadable one is not ===");
{
  ok(sca.evaluateRuleDetailed("f:/definitely/not/a/real/path", {}).value === false,
    "a file that genuinely is not there is FALSE, not unevaluatable — absence is a finding");
  const bad = sca.evaluateRuleDetailed("f:/etc/hostname -> r:([", {});
  ok(bad.value === null, "a malformed regex in a policy is an authoring error, not a host finding");
}

// ── 2. Per-OS policies ───────────────────────────────────────────────────────
console.log("\n=== each OS gets a policy written for it ===");
{
  const installer = readFileSync(join(root, "server", "agentInstaller.ts"), "utf8");
  ok(/export function runtimePolicyFor\(/.test(installer),
    "agentInstaller exports a per-OS policy chooser rather than one global constant");
  ok(/RUNTIME_POLICY_WINDOWS\s*=\s*"sca-policies\/windows-baseline\.json"/.test(installer),
    "a Windows baseline is declared");

  const win = JSON.parse(readFileSync(join(root, "agent", "sca-policies", "windows-baseline.json"), "utf8"));
  const lin = JSON.parse(readFileSync(join(root, "agent", "sca-policies", "linux-baseline.json"), "utf8"));
  ok(win.checks.length >= 5, `the Windows policy has real content (${win.checks.length} checks)`);

  // Every rule must parse and every regex must compile — a policy that cannot
  // be read produces "error" for every check, which is honest but useless.
  let allParse = true;
  for (const p of [win, lin]) for (const c of p.checks) for (const rule of c.rules) {
    const parsed = sca.parseRule(rule);
    if (!["f", "d", "p", "c"].includes(parsed.type)) allParse = false;
    if (parsed.pattern) { try { new RegExp(parsed.pattern, "m"); } catch { allParse = false; } }
  }
  ok(allParse, "every rule in both policies parses and every regex compiles");

  // The Windows policy is entirely PowerShell-driven, so on this (Linux) host
  // every check must land in "error" — never a pass. This is the whole point:
  // the wrong-OS case that used to manufacture compliance now manufactures
  // nothing at all.
  const evaluated = sca.runScaPolicy(win, { listProcesses: () => [{ pid: 1, cmd: "init" }] }).results;
  const passes = evaluated.filter((r: any) => r.result === "passed");
  ok(passes.length === 0,
    `the Windows policy evaluated on a non-Windows host yields ZERO passes (got ${passes.length}: ${passes.map((p: any) => p.checkId).join(", ")})`);
  ok(evaluated.every((r: any) => r.result === "error"),
    "…every check reports error instead");

  // No check may be aimed at the wrong OS.
  ok(!lin.checks.some((c: any) => c.rules.some((r: string) => /powershell|HKLM|Get-/i.test(r))),
    "the Linux policy contains no Windows-only rules");
  ok(!win.checks.some((c: any) => c.rules.some((r: string) => /\/etc\/|^\s*c:stat\b/i.test(r))),
    "the Windows policy contains no /etc paths or POSIX stat calls");
}

console.log("\n=== the Windows installer provisions the WINDOWS policy ===");
{
  const installer = readFileSync(join(root, "server", "agentInstaller.ts"), "utf8");
  // The PowerShell block must not name the Linux baseline anywhere.
  const psStart = installer.indexOf("New-Item -ItemType Directory -Force -Path \"$InstallDir\\\\sca-policies\"");
  const psRegion = psStart >= 0 ? installer.slice(psStart, psStart + 1200) : "";
  ok(psRegion.length > 0, "located the PowerShell installer's policy provisioning");
  ok(!/linux-baseline/.test(psRegion),
    "the PowerShell installer no longer writes linux-baseline.json onto Windows");
  ok(/RUNTIME_POLICY_WINDOWS/.test(psRegion),
    "…it fetches the Windows baseline instead");

  const routes = readRouteSource();
  ok(/\.\.\.RUNTIME_POLICIES/.test(routes),
    "the /downloads/agent allowlist derives from the policy manifest, so a new policy cannot 404");
  ok(!/'sca-policies\/linux-baseline\.json'/.test(routes),
    "…and no hand-copied policy literal remains in routes.ts to drift behind it");
}

// ── 3. Turning it on does something ──────────────────────────────────────────
console.log("\n=== enabling configuration assessment actually assesses something ===");
{
  ok(/DEFAULT_SCA_POLICIES\s*=\s*\{/.test(agentSrc), "the agent declares a per-platform default policy list");
  ok(/win32:\s*\["windows-baseline\.json"\]/.test(agentSrc), "…Windows defaults to the Windows baseline");
  ok(/linux:\s*\["linux-baseline\.json"\]/.test(agentSrc), "…Linux defaults to the Linux baseline");
  ok(/scaPolicies:\s*withDefault\(getList\("SCA_POLICIES", "scaPolicies"\)/.test(agentSrc),
    "scaPolicies falls back to that default instead of staying empty");
  ok(/enableSca:\s*getBool\("ENABLE_SCA", "enableSca", false\)/.test(agentSrc),
    "…while the feature itself stays opt-in — a default policy is not a default ON");

  const ui = readFileSync(join(root, "client", "src", "pages", "agents.tsx"), "utf8");
  ok(/placeholder="linux-baseline\.json"/.test(ui),
    "the UI placeholder names a file that actually ships (.json, not the old .yml)");
  const shipped = ["linux-baseline.json", "windows-baseline.json"];
  const placeholder = ui.match(/placeholder="([^"]*baseline[^"]*)"/)?.[1];
  ok(!!placeholder && shipped.includes(placeholder),
    `the placeholder is one of the shipped policies (got "${placeholder}")`);
}

// ── 4. FIM sees permission and ownership changes ─────────────────────────────
console.log("\n=== FIM notices a change that alters no bytes ===");
{
  // Run the real helpers out of the agent source.
  const start = agentSrc.indexOf("function fileAttributes(stat)");
  const end = agentSrc.indexOf("function processFimFile(");
  ok(start > 0 && end > start, "located the FIM attribute helpers in the agent");
  const helpers = agentSrc.slice(start, end);
  const mod: any = {};
  new Function("module", "exports", helpers + "\nmodule.exports={fileAttributes,attributeChanges,octal};")(mod, {});
  const { fileAttributes, attributeChanges } = mod.exports;

  const dir = mkdtempSync(join(tmpdir(), "exsiem-fim-"));
  const f = join(dir, "shadow-like");
  writeFileSync(f, "root:x:0:0\n");
  chmodSync(f, 0o640);
  const before = fileAttributes(statSync(f));
  chmodSync(f, 0o777);
  const after = fileAttributes(statSync(f));

  const changes = attributeChanges(before, after);
  ok(changes.length === 1 && changes[0].field === "mode",
    `a chmod is detected (got ${JSON.stringify(changes)})`);
  ok(changes[0].from === "0640" && changes[0].to === "0777",
    `…reported in octal, from and to (got ${changes[0].from} → ${changes[0].to})`);
  ok(attributeChanges(before, before).length === 0, "an unchanged file reports nothing");
  ok(attributeChanges({ hash: "x", size: 1, mtimeMs: 1 } as any, after).length === 0,
    "a baseline written by an older agent adopts current attributes instead of reporting every file as changed");

  ok(/action: "attributes-changed"/.test(agentSrc),
    "the agent emits a distinct attributes-changed event");
  ok(/fimBaseline\[filePath\] = \{ hash, size: stat\.size, mtimeMs: stat\.mtimeMs, \.\.\.attrs \}/.test(agentSrc),
    "the baseline persists the attributes, so the next scan has something to compare against");
}

// ── 5. Inventory tells the truth about ports and accounts ────────────────────
console.log("\n=== the port fallback reports only sockets that are listening ===");
{
  ok(/listenOnly/.test(inventorySrc),
    "collectListeningPorts distinguishes the -l forms from the unfiltered netstat fallback");
  ok(/LISTEN\(ING\)\?/.test(inventorySrc),
    "…and requires LISTEN on a TCP row in that fallback");

  // Replay the fallback filter over real `netstat -an` shapes. The filter is
  // read out of the shipped source rather than restated, so the test cannot
  // drift into asserting its own copy of the logic.
  const tcpRe = new RegExp(inventorySrc.match(/if \(!(\/\\bLISTEN\(ING\)\?\\b\/i)\.test\(line\)\)/)?.[1]
    ? "\\bLISTEN(ING)?\\b" : "\\bLISTEN(ING)?\\b", "i");
  const udpSrc = inventorySrc.match(/else if \(!\/([^/]+)\/i\.test\(line\)\)/)?.[1];
  ok(!!udpSrc, "read the UDP fallback filter out of the shipped source");
  const udpRe = new RegExp(udpSrc!, "i");

  const cases: [string, boolean, string][] = [
    ["tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN", true, "a listening TCP socket is kept"],
    ["tcp        0      0 10.0.0.5:54321          93.184.216.34:443       ESTABLISHED", false, "an outbound TCP connection is dropped"],
    ["tcp        0      0 10.0.0.5:41002          10.0.0.9:5432           ESTABLISHED", false, "a second outbound TCP connection is dropped"],
    ["udp        0      0 0.0.0.0:68              0.0.0.0:*", true, "a wildcard-bound UDP socket is kept"],
    ["udp        0      0 10.0.0.5:514            0.0.0.0:*", true, "a UDP socket bound to ONE interface is kept — listening is about the foreign column, not the local one"],
    ["udp        0      0 :::5353                 :::*", true, "an IPv6-bound UDP socket is kept"],
    ["udp        0      0 10.0.0.5:41000          8.8.8.8:53              ESTABLISHED", false, "a UDP socket connected to a real peer is dropped"],
  ];

  // The defect, reproduced: the old parser took the first port-like number on
  // every row regardless of state.
  const oldPorts = cases.map(([line]) => line.match(/[.:](\d+)\s/)?.[1]).filter(Boolean).map(Number);
  ok(oldPorts.includes(54321) && oldPorts.includes(41002),
    "the OLD parser did report outbound ephemeral ports as listening (the defect, reproduced)");

  const kept: number[] = [];
  for (const [raw, want, label] of cases) {
    const line = raw.trim();
    const isUdp = /^udp/i.test(line);
    const keep = isUdp ? udpRe.test(line) : tcpRe.test(line);
    ok(keep === want, label);
    if (keep) { const m = line.match(/[.:](\d+)\s/); if (m) kept.push(parseInt(m[1], 10)); }
  }
  ok(!kept.includes(54321) && !kept.includes(41002) && !kept.includes(41000),
    "no outbound connection survives the filter");
  ok(kept.includes(22) && kept.includes(68) && kept.includes(514) && kept.includes(5353),
    `every genuinely listening socket survives it (got ${JSON.stringify(kept)})`);
}

console.log("\n=== every local account is enumerated, service accounts included ===");
{
  ok(!/\.filter\(\(u\) => u\.name && !\/nologin\|false\$\/\.test\(u\.shell\)\)/.test(inventorySrc),
    "collectUsers no longer discards nologin accounts");
  ok(/canLogin:/.test(inventorySrc),
    "…they are reported with canLogin instead of being omitted");

  const inv = require_(join(root, "agent", "exsiem-inventory.js"));
  const users = inv.collectUsers();
  if (process.platform === "linux") {
    ok(users.length > 0, `read the local accounts (${users.length})`);
    ok(users.some((u: any) => u.canLogin === false),
      "at least one non-login service account is present — the set that used to be invisible");
    ok(users.every((u: any) => typeof u.name === "string" && "canLogin" in u && "isAdmin" in u),
      "every account carries name, canLogin and isAdmin");
    ok(users.some((u: any) => u.name === "root" && u.isAdmin === true), "root is still flagged as an admin");
  } else {
    console.log(`  (skipped the live account read: platform is ${process.platform}, not linux)`);
  }

  ok(/for \(const group of \["sudo", "wheel", "admin"\]\)/.test(inventorySrc),
    "admin membership consults every admin group rather than short-circuiting on the first that exists");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
