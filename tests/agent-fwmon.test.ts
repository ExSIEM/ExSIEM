/**
 * Agent Host-firewall Change-Monitor Tests
 * (MITRE T1562.004 Impair Defenses: Disable or Modify System Firewall).
 *
 * Exercises agent/exsiem-fwmon.js with a fully injected exec/clock collaborator —
 * no live OS needed:
 *  - pure parsers: parseUfwStatus (Status active/inactive + ALLOW rule table,
 *    DENY/LIMIT skipped, source + IPv6 + verbose Default line), parseIptablesSave
 *    (INPUT policy + ACCEPT --dport rules + the ACCEPT-policy-no-restrictive-rule
 *    "disabled" heuristic), parseNetshProfiles (per-profile State ON/OFF),
 *    parseNetshRules (Enabled=Yes + Action=Allow + Direction=In only, normalized
 *    by Protocol+LocalPort, RemoteIP source), parseSocketfilterState, parsePfRules,
 *    makeRule (stable key + proto/port/source normalization)
 *  - diffFirewall disabled/enabled per-profile + rulesAdded/rulesRemoved + the
 *    flushed-ruleset flag, shared-profile-only comparison, null-safe
 *  - baseline-then-diff lifecycle: first poll seeds silently (no events, a summary
 *    log), later polls emit disabled(error)/re-enabled(info) + rule-added(warning)
 *    /rule-removed(warning on flush | info) — per platform (Linux ufw / iptables /
 *    firewalld; Windows netsh; macOS socketfilterfw + pfctl)
 *  - each emitted event carries source/category 'firewall'/'firewall' + MITRE
 *    T1562.004 + mitre{} + backend + changeType + correct level
 *  - the emit path is rate-limited with a drop-count summary
 *  - this module does NOT feed pre-detection (no evalProcess dependency)
 *  - garbage / throwing exec never propagate out of poll()/enumerate()
 *
 * Same standalone style as tests/agent-usbmon.test.ts / agent-identity.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createFwMon,
  TECHNIQUES,
  DEFAULT_TECHNIQUE_ID,
  parseUfwStatus,
  parseIptablesSave,
  parseNetshProfiles,
  parseNetshRules,
  parseSocketfilterState,
  parsePfRules,
  diffFirewall,
  makeRule,
  techniqueFamily,
} = requireCjs("../agent/exsiem-fwmon.js");

// ── Test framework ────────────────────────────────────────────────────────────
let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = JSON.stringify(a) === JSON.stringify(e);
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// ── Harness: an injectable exec + clock ───────────────────────────────────────
interface Sys {
  platform?: string;
  exec?: Record<string, string>;   // command-substring -> output
  maxEventsPerSec?: number;
  startAt?: number;
}
interface Harness {
  p: any;
  events: any[];
  logs: string[];
  clock: { t: number };
  execMap: Record<string, string>;
}
function makeFw(sys: Sys = {}): Harness {
  const events: any[] = [];
  const logs: string[] = [];
  const clock = { t: sys.startAt ?? 1_800_000_000_000 };
  const execMap = sys.exec || {};
  const p = createFwMon({
    platform: sys.platform || "linux",
    now: () => clock.t,
    maxEventsPerSec: sys.maxEventsPerSec,
    log: (m: string) => logs.push(m),
    emit: (ev: any) => events.push(ev),
    exec: (cmd: string) => {
      for (const key of Object.keys(execMap)) if (cmd.includes(key)) return execMap[key];
      return "";
    },
    readFileSync: (path: string) => { throw new Error("ENOENT " + path); },
    existsSync: () => false,
  });
  return { p, events, logs, clock, execMap };
}

const changes = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.changeType);
const byType = (h: Harness, t: string) => changes(h).filter((e) => e.metadata.changeType === t);
const dropSummaries = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.droppedCount != null);
const keys = (rules: any[]) => rules.map((r) => r.key).sort();

// ── Pure parser: parseUfwStatus ───────────────────────────────────────────────
section("Pure parser: parseUfwStatus");
{
  const active = [
    "Status: active",
    "",
    "To                         Action      From",
    "--                         ------      ----",
    "22/tcp                     ALLOW       Anywhere",
    "80/tcp                     ALLOW       Anywhere",
    "25/tcp                     DENY        Anywhere",
    "22/tcp                     LIMIT       Anywhere",
    "8080/tcp                   ALLOW       192.168.1.0/24",
  ].join("\n");
  const r = parseUfwStatus(active);
  assertEq(r.enabled, true, "ufw: Status active -> enabled true");
  assertEq(r.rules.length, 3, "ufw: only ALLOW rules kept (DENY + LIMIT skipped)");
  const ssh = r.rules.find((x: any) => x.port === "22");
  assert(!!ssh, "ufw: 22/tcp allow rule present");
  assertEq(ssh.proto, "tcp", "ufw: proto tcp parsed");
  assertEq(ssh.action, "allow", "ufw: action normalized to allow");
  assertEq(ssh.direction, "in", "ufw: To/From table direction is in");
  assertEq(ssh.source, null, "ufw: Anywhere source -> null");
  assertEq(ssh.key, "in|allow|tcp|22|any|any", "ufw: stable key");
  const sub = r.rules.find((x: any) => x.port === "8080");
  assertEq(sub.source, "192.168.1.0/24", "ufw: non-Anywhere source captured");
  assertEq(sub.key, "in|allow|tcp|8080|192.168.1.0/24|any", "ufw: source rides the key");

  // Verbose form (with the Default deny/allow line that must NOT become a rule) +
  // "ALLOW IN" direction token + a proto-less port + an IPv6 duplicate row.
  const verbose = [
    "Status: active",
    "Logging: on (low)",
    "Default: deny (incoming), allow (outgoing), disabled (routed)",
    "New profiles: skip",
    "",
    "To                         Action      From",
    "--                         ------      ----",
    "22/tcp                     ALLOW IN    Anywhere",
    "443                        ALLOW IN    Anywhere",
    "22/tcp (v6)                ALLOW IN    Anywhere (v6)",
  ].join("\n");
  const v = parseUfwStatus(verbose);
  assertEq(v.enabled, true, "ufw-verbose: enabled true");
  assert(!v.rules.some((x: any) => x.action !== "allow"), "ufw-verbose: Default deny/allow line is not a rule");
  const anyPort = v.rules.find((x: any) => x.port === "443");
  assertEq(anyPort.proto, "any", "ufw-verbose: proto-less port -> proto any");
  const uniqueKeys = new Set(v.rules.map((x: any) => x.key));
  assert(uniqueKeys.has("in|allow|tcp|22|any|any"), "ufw-verbose: IPv6 dup row collapses to the same key");

  assertEq(parseUfwStatus("Status: inactive\n").enabled, false, "ufw: Status inactive -> enabled false");
  assertEq(parseUfwStatus("Status: inactive\n").rules.length, 0, "ufw: inactive -> no rules");
  assertEq(parseUfwStatus("").enabled, null, "ufw: empty -> enabled null");
  assertEq(parseUfwStatus(null as any).rules.length, 0, "ufw: null -> [] (no throw)");
}

// ── Pure parser: parseIptablesSave ────────────────────────────────────────────
section("Pure parser: parseIptablesSave");
{
  const dropPolicy = [
    "*filter",
    ":INPUT DROP [0:0]",
    ":FORWARD DROP [0:0]",
    ":OUTPUT ACCEPT [0:0]",
    "-A INPUT -i lo -j ACCEPT",
    "-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT",
    "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT",
    "-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT -s 10.0.0.0/8",
    "-A INPUT -j DROP",
    "COMMIT",
  ].join("\n");
  const r = parseIptablesSave(dropPolicy);
  assertEq(r.policy, "DROP", "iptables: INPUT policy DROP parsed");
  assertEq(r.enabled, true, "iptables: DROP policy -> enabled");
  assertEq(r.rules.length, 2, "iptables: only ACCEPT rules with a --dport counted (lo/state skipped)");
  const ssh = r.rules.find((x: any) => x.port === "22");
  assertEq(ssh.proto, "tcp", "iptables: proto tcp");
  assertEq(ssh.direction, "in", "iptables: INPUT chain -> direction in");
  assertEq(ssh.key, "in|allow|tcp|22|any|any", "iptables: stable key");
  const web = r.rules.find((x: any) => x.port === "80");
  assertEq(web.source, "10.0.0.0/8", "iptables: -s source captured");

  // The documented "disabled" heuristic: INPUT policy ACCEPT with NO restrictive
  // (DROP/REJECT) rule == the firewall is effectively off.
  const openAccept = [":INPUT ACCEPT [0:0]", ":FORWARD ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]"].join("\n");
  const open = parseIptablesSave(openAccept);
  assertEq(open.policy, "ACCEPT", "iptables: ACCEPT policy parsed");
  assertEq(open.enabled, false, "iptables: ACCEPT policy + no restrictive rule -> DISABLED (heuristic)");

  // ACCEPT policy but WITH an explicit DROP rule -> the firewall is doing its job.
  const acceptWithDrop = [":INPUT ACCEPT [0:0]", "-A INPUT -p tcp --dport 22 -j ACCEPT", "-A INPUT -j DROP"].join("\n");
  const awd = parseIptablesSave(acceptWithDrop);
  assertEq(awd.enabled, true, "iptables: ACCEPT policy + a DROP rule -> enabled (restrictive present)");
  assertEq(awd.rules.length, 1, "iptables: the dport-22 allow is still surfaced");

  // `iptables -S` -P form + default policy when absent.
  const sForm = ["-P INPUT DROP", "-P FORWARD ACCEPT", "-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT"].join("\n");
  const s = parseIptablesSave(sForm);
  assertEq(s.policy, "DROP", "iptables -S: -P INPUT DROP parsed");
  assertEq(s.rules[0].port, "443", "iptables -S: --dport 443 rule parsed");
  assertEq(parseIptablesSave("").policy, "ACCEPT", "iptables: no policy line -> defaults to kernel ACCEPT");
  assertEq(parseIptablesSave(null as any).rules.length, 0, "iptables: null -> [] (no throw)");
}

// ── Pure parser: parseNetshProfiles ───────────────────────────────────────────
section("Pure parser: parseNetshProfiles");
{
  const text = [
    "Domain Profile Settings:",
    "----------------------------------------------------------------------",
    "State                                 ON",
    "",
    "Private Profile Settings:",
    "----------------------------------------------------------------------",
    "State                                 OFF",
    "",
    "Public Profile Settings:",
    "----------------------------------------------------------------------",
    "State                                 ON",
  ].join("\n");
  const p = parseNetshProfiles(text);
  assertEq(p, { Domain: true, Private: false, Public: true }, "netsh-profiles: per-profile State ON/OFF mapped");
  assertEq(parseNetshProfiles(""), {}, "netsh-profiles: empty -> {}");
  assertEq(parseNetshProfiles(null as any), {}, "netsh-profiles: null -> {} (no throw)");
}

// ── Pure parser: parseNetshRules ──────────────────────────────────────────────
section("Pure parser: parseNetshRules");
{
  const text = [
    "Rule Name:                            Allow SSH",
    "----------------------------------------------------------------------",
    "Enabled:                              Yes",
    "Direction:                            In",
    "Profiles:                             Domain,Private,Public",
    "RemoteIP:                             Any",
    "Protocol:                             TCP",
    "LocalPort:                            22",
    "RemotePort:                           Any",
    "Action:                               Allow",
    "",
    "Rule Name:                            Blocked RDP",
    "----------------------------------------------------------------------",
    "Enabled:                              Yes",
    "Direction:                            In",
    "Protocol:                             TCP",
    "LocalPort:                            3389",
    "Action:                               Block",
    "",
    "Rule Name:                            Disabled Allow",
    "----------------------------------------------------------------------",
    "Enabled:                              No",
    "Direction:                            In",
    "Protocol:                             TCP",
    "LocalPort:                            8080",
    "Action:                               Allow",
    "",
    "Rule Name:                            Outbound Allow",
    "----------------------------------------------------------------------",
    "Enabled:                              Yes",
    "Direction:                            Out",
    "Protocol:                             TCP",
    "LocalPort:                            9000",
    "Action:                               Allow",
    "",
    "Rule Name:                            Allow From Subnet",
    "----------------------------------------------------------------------",
    "Enabled:                              Yes",
    "Direction:                            In",
    "RemoteIP:                             10.0.0.0/8",
    "Protocol:                             TCP",
    "LocalPort:                            445",
    "Action:                               Allow",
  ].join("\n");
  const rules = parseNetshRules(text);
  assertEq(rules.length, 2, "netsh-rules: only Enabled=Yes + Action=Allow + Direction=In kept");
  const ssh = rules.find((x: any) => x.port === "22");
  assert(!!ssh, "netsh-rules: allowed inbound SSH kept");
  assertEq(ssh.proto, "tcp", "netsh-rules: Protocol lower-cased");
  assertEq(ssh.direction, "in", "netsh-rules: direction in");
  assertEq(ssh.source, null, "netsh-rules: RemoteIP Any -> source null");
  assertEq(ssh.key, "in|allow|tcp|22|any|any", "netsh-rules: stable key");
  assertEq(ssh.name, "Allow SSH", "netsh-rules: rule name carried");
  const subnet = rules.find((x: any) => x.port === "445");
  assertEq(subnet.source, "10.0.0.0/8", "netsh-rules: non-Any RemoteIP -> source");
  assert(!rules.some((x: any) => x.port === "3389"), "netsh-rules: Block action excluded");
  assert(!rules.some((x: any) => x.port === "8080"), "netsh-rules: Enabled=No excluded");
  assert(!rules.some((x: any) => x.port === "9000"), "netsh-rules: Direction Out excluded");
  assertEq(parseNetshRules("").length, 0, "netsh-rules: empty -> []");
  assertEq(parseNetshRules(null as any).length, 0, "netsh-rules: null -> [] (no throw)");
}

// ── Pure parser: parseSocketfilterState + parsePfRules ────────────────────────
section("Pure parser: parseSocketfilterState + parsePfRules");
{
  assertEq(parseSocketfilterState("Firewall is enabled. (State = 1)"), true, "socketfilter: State = 1 -> enabled");
  assertEq(parseSocketfilterState("Firewall is disabled. (State = 0)"), false, "socketfilter: State = 0 -> disabled");
  assertEq(parseSocketfilterState("Firewall is disabled."), false, "socketfilter: phrasing 'disabled' -> false");
  assertEq(parseSocketfilterState("Firewall is enabled."), true, "socketfilter: phrasing 'enabled' -> true");
  assertEq(parseSocketfilterState(""), null, "socketfilter: empty -> null");
  assertEq(parseSocketfilterState(null as any), null, "socketfilter: null -> null (no throw)");

  const pf = [
    "pass in proto tcp from any to any port = 22 flags S/SA keep state",
    "block drop in all",
    "pass in proto udp from any to any port = 53",
    "pass out all",
  ].join("\n");
  const rules = parsePfRules(pf);
  assertEq(rules.length, 2, "pf: only 'pass in ... port N' rules (block + pass out ignored)");
  assertEq(keys(rules), ["in|allow|tcp|22|any|any", "in|allow|udp|53|any|any"], "pf: tcp/22 + udp/53 parsed");
  assertEq(parsePfRules("").length, 0, "pf: empty -> []");
  assertEq(parsePfRules(null as any).length, 0, "pf: null -> [] (no throw)");
}

// ── Helpers: makeRule / techniqueFamily ───────────────────────────────────────
section("Helpers: makeRule / techniqueFamily");
{
  const r = makeRule({ proto: "TCP", port: "22" });
  assertEq(r.proto, "tcp", "makeRule: proto lower-cased");
  assertEq(r.port, "22", "makeRule: port preserved");
  assertEq(r.action, "allow", "makeRule: action always allow");
  assertEq(r.direction, "in", "makeRule: default direction in");
  assertEq(r.source, null, "makeRule: missing source -> null");
  assertEq(r.key, "in|allow|tcp|22|any|any", "makeRule: stable key");
  const bare = makeRule({});
  assertEq(bare.proto, "any", "makeRule: missing proto -> any");
  assertEq(bare.port, null, "makeRule: missing port -> null");
  assertEq(bare.key, "in|allow|any|any|any|any", "makeRule: all-any key");
  const out = makeRule({ direction: "out", proto: "udp", port: "53", source: "10.0.0.0/8" });
  assertEq(out.direction, "out", "makeRule: explicit out direction");
  assertEq(out.key, "out|allow|udp|53|10.0.0.0/8|any", "makeRule: direction + source in key");
  assertEq(makeRule(null as any).proto, "any", "makeRule: null -> defaults (no throw)");
  assertEq(techniqueFamily("T1562.004"), "T1562", "techniqueFamily: sub -> family");
  assertEq(techniqueFamily("T1562"), "T1562", "techniqueFamily: family unchanged");
  assertEq(DEFAULT_TECHNIQUE_ID, "T1562.004", "default technique id is T1562.004");
  assert(typeof TECHNIQUES["T1562.004"] === "string" && TECHNIQUES["T1562.004"].length > 0, "TECHNIQUES has T1562.004");
  assert(typeof TECHNIQUES["T1562"] === "string", "TECHNIQUES has T1562 base");
}

// ── diffFirewall ──────────────────────────────────────────────────────────────
section("diffFirewall: disabled / enabled / rules / flush");
{
  const rule22 = makeRule({ proto: "tcp", port: "22" });
  const rule80 = makeRule({ proto: "tcp", port: "80" });

  const disabled = diffFirewall(
    { backend: "ufw", profiles: { ufw: true }, rules: [rule22] },
    { backend: "ufw", profiles: { ufw: false }, rules: [rule22] },
  );
  assertEq(disabled.disabled.length, 1, "diff: enabled->disabled yields one disabled");
  assertEq(disabled.disabled[0].profile, "ufw", "diff: disabled names the profile");
  assertEq(disabled.disabled[0].changeType, "disabled", "diff: disabled changeType");
  assertEq(disabled.enabled.length, 0, "diff: nothing re-enabled here");

  const enabled = diffFirewall(
    { profiles: { ufw: false }, rules: [] },
    { profiles: { ufw: true }, rules: [] },
  );
  assertEq(enabled.enabled.length, 1, "diff: disabled->enabled yields one enabled");
  assertEq(enabled.enabled[0].changeType, "enabled", "diff: enabled changeType");

  const added = diffFirewall(
    { profiles: { ufw: true }, rules: [rule22] },
    { profiles: { ufw: true }, rules: [rule22, rule80] },
  );
  assertEq(added.rulesAdded.map((r: any) => r.port), ["80"], "diff: new rule -> rulesAdded");
  assertEq(added.rulesAdded[0].changeType, "rule-added", "diff: rule-added changeType");
  assertEq(added.flushed, false, "diff: adding a rule is not a flush");

  const removed1 = diffFirewall(
    { profiles: { ufw: true }, rules: [rule22, rule80] },
    { profiles: { ufw: true }, rules: [rule22] },
  );
  assertEq(removed1.rulesRemoved.map((r: any) => r.port), ["80"], "diff: gone rule -> rulesRemoved");
  assertEq(removed1.rulesRemoved[0].changeType, "rule-removed", "diff: rule-removed changeType");
  assertEq(removed1.flushed, false, "diff: single removal with rules remaining is NOT a flush");

  const flushed = diffFirewall(
    { profiles: { ufw: true }, rules: [rule22, rule80] },
    { profiles: { ufw: true }, rules: [] },
  );
  assertEq(flushed.rulesRemoved.length, 2, "diff: all rules gone -> both removed");
  assertEq(flushed.flushed, true, "diff: ruleset went non-empty -> empty => flushed");

  // Only profiles present in BOTH states are compared (backend switch != churn).
  const switched = diffFirewall(
    { profiles: { ufw: true }, rules: [] },
    { profiles: { iptables: false }, rules: [] },
  );
  assertEq(switched.disabled.length, 0, "diff: backend switch does not fabricate a disabled");
  assertEq(switched.enabled.length, 0, "diff: backend switch does not fabricate an enabled");

  const nul = diffFirewall(null as any, undefined as any);
  assert(nul.disabled.length === 0 && nul.enabled.length === 0 && nul.rulesAdded.length === 0 && nul.rulesRemoved.length === 0,
    "diff: null/undefined states -> all empty (no throw)");
  assertEq(nul.flushed, false, "diff: null states -> flushed false");
}

// ── Linux ufw lifecycle ───────────────────────────────────────────────────────
section("Linux ufw lifecycle: baseline -> disabled / re-enabled");
{
  const h = makeFw({ platform: "linux", exec: { "ufw status": "Status: active\n" } });
  assertEq(h.p.isPollDriven(), true, "ufw: isPollDriven true");
  assertEq(h.p.start(), "firewall-poll", "ufw: start() source firewall-poll");
  assertEq(h.p.getSource(), "firewall-poll", "ufw: getSource firewall-poll");

  h.p.poll(); // baseline (ufw active, no rules)
  assertEq(changes(h).length, 0, "ufw: first poll emits nothing (baseline)");
  assert(h.logs.some((l) => /baseline established/.test(l)), "ufw: baseline summary logged");

  // Disable ufw -> DISABLED (error).
  h.execMap["ufw status"] = "Status: inactive\n";
  h.p.poll();
  const dis = byType(h, "disabled");
  assertEq(dis.length, 1, "ufw: disabling emits one disabled event");
  assertEq(dis[0].level, "error", "ufw: disabled is level error");
  assertEq(dis[0].source, "firewall", "ufw: event source firewall");
  assertEq(dis[0].category, "firewall", "ufw: event category firewall");
  assertEq(dis[0].metadata.changeType, "disabled", "ufw: metadata changeType disabled");
  assertEq(dis[0].metadata.backend, "ufw", "ufw: metadata backend ufw");
  assertEq(dis[0].metadata.techniqueId, "T1562.004", "ufw: disabled carries T1562.004");
  assertEq(dis[0].metadata.mitre.techniqueName, TECHNIQUES["T1562.004"], "ufw: disabled carries mitre{} name");
  assert(/DISABLED/.test(dis[0].message), "ufw: message says DISABLED");
  assert(typeof dis[0].timestamp === "string", "ufw: event carries a timestamp");

  // Re-enable ufw -> RE-ENABLED (info).
  h.events.length = 0;
  h.execMap["ufw status"] = "Status: active\n";
  h.p.poll();
  const en = byType(h, "enabled");
  assertEq(en.length, 1, "ufw: re-enabling emits one enabled event");
  assertEq(en[0].level, "info", "ufw: re-enabled is level info");
  assertEq(en[0].metadata.changeType, "enabled", "ufw: metadata changeType enabled");

  // Unchanged re-poll -> no churn.
  h.events.length = 0;
  h.p.poll();
  assertEq(changes(h).length, 0, "ufw: unchanged re-poll emits nothing");
}

// ── Linux ufw rule add / remove / flush ───────────────────────────────────────
section("Linux ufw rule add / remove / flush");
{
  const withRule = (port: string) => [
    "Status: active",
    "",
    "To          Action   From",
    "--          ------   ----",
    `${port}/tcp     ALLOW    Anywhere`,
  ].join("\n");

  const h = makeFw({ platform: "linux", exec: { "ufw status": withRule("22") } });
  h.p.poll(); // baseline (rule 22)
  assertEq(h.p.baselineSize(), 2, "ufw: baseline size = 1 profile + 1 rule");

  // Add an inbound allow rule -> WARNING.
  h.execMap["ufw status"] = [
    "Status: active", "", "To  Action  From", "-- ------ ----",
    "22/tcp     ALLOW    Anywhere", "80/tcp     ALLOW    Anywhere",
  ].join("\n");
  h.p.poll();
  const add = byType(h, "rule-added");
  assertEq(add.length, 1, "ufw: adding a rule emits one rule-added event");
  assertEq(add[0].level, "warning", "ufw: rule-added is level warning");
  assertEq(add[0].metadata.port, "80", "ufw: rule-added carries the port");
  assertEq(add[0].metadata.proto, "tcp", "ufw: rule-added carries the proto");
  assertEq(add[0].metadata.changeType, "rule-added", "ufw: rule-added changeType");
  assertEq(add[0].metadata.techniqueId, "T1562.004", "ufw: rule-added carries T1562.004");
  assert(/80/.test(add[0].message), "ufw: rule-added message names the port");
  assert(/expose a listener/.test(add[0].message), "ufw: rule-added message flags listener exposure");

  // Remove ONE rule while another remains -> low-noise INFO (not a flush).
  h.events.length = 0;
  h.execMap["ufw status"] = withRule("22");
  h.p.poll();
  const rem = byType(h, "rule-removed");
  assertEq(rem.length, 1, "ufw: removing one rule (another remains) emits one rule-removed");
  assertEq(rem[0].level, "info", "ufw: benign single removal is level info");
  assertEq(rem[0].metadata.port, "80", "ufw: rule-removed carries the removed port");

  // Flush the whole ruleset (firewall still active) -> WARNING (evasion).
  h.events.length = 0;
  h.execMap["ufw status"] = "Status: active\n";
  h.p.poll();
  const flush = byType(h, "rule-removed");
  assertEq(flush.length, 1, "ufw: flushing the last rule emits a rule-removed");
  assertEq(flush[0].level, "warning", "ufw: flush of the protective ruleset is level warning");
  assert(/flushed/.test(flush[0].message), "ufw: flush message notes the ruleset flush");
}

// ── Linux iptables fallback + firewalld ───────────────────────────────────────
section("Linux iptables fallback + firewalld");
{
  // No ufw status -> falls through to iptables-save.
  const h = makeFw({
    platform: "linux",
    exec: {
      "iptables-save": [":INPUT DROP [0:0]", "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"].join("\n"),
    },
  });
  const st = h.p.enumerate();
  assertEq(st.backend, "iptables", "iptables: backend selected when ufw absent");
  assertEq(st.profiles, { iptables: true }, "iptables: DROP policy -> enabled profile");
  assertEq(st.rules.length, 1, "iptables: dport-22 allow enumerated");

  // iptables disable heuristic through the lifecycle: DROP -> open ACCEPT.
  h.p.poll(); // baseline (enabled)
  h.execMap["iptables-save"] = ":INPUT ACCEPT [0:0]\n";
  h.p.poll();
  const dis = byType(h, "disabled");
  assertEq(dis.length, 1, "iptables: policy flip to open ACCEPT emits disabled");
  assertEq(dis[0].metadata.backend, "iptables", "iptables: disabled backend iptables");

  // firewalld: only reached when ufw + iptables are absent.
  const fd = makeFw({ platform: "linux", exec: { "firewall-cmd --state": "running\n" } });
  const fst = fd.p.enumerate();
  assertEq(fst.backend, "firewalld", "firewalld: backend selected when ufw+iptables absent");
  assertEq(fst.profiles, { firewalld: true }, "firewalld: 'running' -> enabled");
  const fd2 = makeFw({ platform: "linux", exec: { "firewall-cmd --state": "not running\n" } });
  assertEq(fd2.p.enumerate().profiles, { firewalld: false }, "firewalld: 'not running' -> disabled");
}

// ── Windows netsh lifecycle ───────────────────────────────────────────────────
section("Windows netsh: enumeration + profile disable");
{
  const allOn = [
    "Domain Profile Settings:", "----", "State                                 ON", "",
    "Private Profile Settings:", "----", "State                                 ON", "",
    "Public Profile Settings:", "----", "State                                 ON",
  ].join("\n");
  const rules = [
    "Rule Name:                            Allow SSH", "----",
    "Enabled:                              Yes", "Direction:                            In",
    "Protocol:                             TCP", "LocalPort:                            22",
    "Action:                               Allow",
  ].join("\n");
  const h = makeFw({
    platform: "win32",
    exec: { "allprofiles state": allOn, "show rule": rules },
  });
  const st = h.p.enumerate();
  assertEq(st.backend, "netsh", "windows: backend netsh");
  assertEq(st.profiles, { Domain: true, Private: true, Public: true }, "windows: all profiles ON");
  assertEq(st.rules.length, 1, "windows: one inbound allow rule enumerated");
  assertEq(st.rules[0].key, "in|allow|tcp|22|any|any", "windows: rule normalized to a stable key");

  h.p.poll(); // baseline
  // Flip Public OFF -> DISABLED (error) for that profile.
  h.execMap["allprofiles state"] = [
    "Domain Profile Settings:", "----", "State                                 ON", "",
    "Private Profile Settings:", "----", "State                                 ON", "",
    "Public Profile Settings:", "----", "State                                 OFF",
  ].join("\n");
  h.p.poll();
  const dis = byType(h, "disabled");
  assertEq(dis.length, 1, "windows: turning a profile OFF emits one disabled");
  assertEq(dis[0].metadata.profile, "Public", "windows: disabled names the Public profile");
  assertEq(dis[0].level, "error", "windows: profile disable is level error");
  assertEq(dis[0].metadata.backend, "netsh", "windows: backend netsh in metadata");
}

// ── macOS socketfilterfw + pfctl ──────────────────────────────────────────────
section("macOS socketfilterfw + pfctl");
{
  const h = makeFw({
    platform: "darwin",
    exec: {
      "getglobalstate": "Firewall is enabled. (State = 1)",
      "pfctl -sr": "pass in proto tcp from any to any port = 22\nblock drop in all",
    },
  });
  const st = h.p.enumerate();
  assertEq(st.backend, "socketfilterfw", "macos: backend socketfilterfw");
  assertEq(st.profiles, { alf: true }, "macos: application firewall enabled");
  assertEq(st.rules.length, 1, "macos: pf 'pass in port 22' enumerated");

  h.p.poll(); // baseline
  // Disable the application firewall -> DISABLED (error).
  h.execMap["getglobalstate"] = "Firewall is disabled. (State = 0)";
  h.p.poll();
  const dis = byType(h, "disabled");
  assertEq(dis.length, 1, "macos: turning the app firewall off emits disabled");
  assertEq(dis[0].metadata.profile, "alf", "macos: disabled names the alf profile");
  assertEq(dis[0].level, "error", "macos: app-firewall disable is level error");
}

// ── Rate limiting ─────────────────────────────────────────────────────────────
section("Rate limiting");
{
  const manyRules = (n: number) => {
    const lines = ["Status: active", "", "To Action From", "-- ------ ----"];
    for (let i = 0; i < n; i++) lines.push(`${1000 + i}/tcp     ALLOW    Anywhere`);
    return lines.join("\n");
  };
  const h = makeFw({ platform: "linux", maxEventsPerSec: 2, exec: { "ufw status": "Status: active\n" } });
  h.p.poll(); // baseline (no rules)
  h.execMap["ufw status"] = manyRules(6);
  h.p.poll();
  assertEq(byType(h, "rule-added").length, 2, "rate-limit: at most 2 change events/sec");
  assert(dropSummaries(h).length >= 1, "rate-limit: a drop-count summary is emitted");
  assertEq(dropSummaries(h)[0].source, "firewall", "rate-limit: drop summary source firewall");
  assertEq(dropSummaries(h)[0].category, "firewall", "rate-limit: drop summary category firewall");
}

// ── No pre-detection dependency ───────────────────────────────────────────────
section("No evalProcess / pre-detection feed");
{
  // The factory takes NO evalProcess (firewall state is not a process) and must
  // never emit a pre-detection event — only firewall events.
  const events: any[] = [];
  const p = createFwMon({
    platform: "linux",
    now: () => 1_800_000_000_000,
    emit: (ev: any) => events.push(ev),
    exec: (cmd: string) => (cmd.includes("ufw status") ? "Status: active\n" : ""),
  });
  p.start();
  p.poll(); // baseline
  assert(!events.some((e) => e.source === "pre-detection"), "no-predetect: no pre-detection events ever emitted");
  assert(events.every((e) => e.source === undefined || e.source === "firewall"), "no-predetect: only firewall-source events");
}

// ── Resilience ────────────────────────────────────────────────────────────────
section("Resilience — throwing / empty exec isolated");
{
  const h = makeFw({ platform: "linux" }); // empty exec map => every command yields ""
  let threw = false;
  try {
    h.p.start();
    h.p.poll(); // baseline (empty state)
    h.p.poll(); // diff (still empty)
    h.p.enumerate();
    h.p.stop();
  } catch { threw = true; }
  assert(!threw, "resilience: empty exec never throws out of poll()/enumerate()");
  assertEq(changes(h).length, 0, "resilience: no spurious change events");
  assertEq(h.p.baselineSize(), 0, "resilience: stop() clears the baseline");

  // An exec that THROWS is caught by safeExec.
  const events: any[] = [];
  const bad = createFwMon({
    platform: "linux",
    emit: (ev: any) => events.push(ev),
    log: () => {},
    exec: () => { throw new Error("exec blew up"); },
  });
  let threw2 = false;
  try { bad.start(); bad.poll(); bad.poll(); } catch { threw2 = true; }
  assert(!threw2, "resilience: a throwing exec is isolated (no propagation)");

  // Unknown platform enumerates to an empty state without throwing.
  const other = makeFw({ platform: "freebsd" });
  assertEq(other.p.enumerate().backend, null, "resilience: unknown platform -> empty state");
  assertEq(other.p.enumerate().rules.length, 0, "resilience: unknown platform -> no rules");

  // Garbage inputs to the pure parsers never throw.
  let threw3 = false;
  try {
    parseUfwStatus(null as any);
    parseIptablesSave(undefined as any);
    parseNetshProfiles(null as any);
    parseNetshRules(undefined as any);
    parseSocketfilterState(null as any);
    parsePfRules(undefined as any);
    diffFirewall("x" as any, 5 as any);
    makeRule(null as any);
  } catch { threw3 = true; }
  assert(!threw3, "resilience: pure parsers tolerate null/garbage");
}

// ── Summary ───────────────────────────────────────────────────────────────────
console.log(`\n${"═".repeat(60)}`);
console.log(`Firewall-monitor tests: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`  ❌ ${f}`);
  process.exit(1);
}
console.log("All firewall-monitor tests passed ✅");
