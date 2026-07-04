/**
 * Agent Container / Docker Runtime Monitor Tests
 *
 * Exercises agent/exsiem-container.js — the poll-based container monitor shipped
 * with the endpoint agent — with a fully injected exec collector returning
 * fixture `docker ps` / `docker inspect` JSON and a controllable clock, so no
 * live container runtime is needed:
 *  - runtime detection order (docker → podman → nerdctl) and honest fallback
 *    to disabled when none is reachable
 *  - `ps --format {{json .}}` + `inspect` parsing and merge into flat rows
 *  - each risky-config flag firing on the right posture (privileged, host net,
 *    host pid, docker.sock mount, root user, dangerous caps) and NOT firing on a
 *    hardened non-root container
 *  - once-per-(container,risk) suppression across cycles
 *  - lifecycle new/stopped diff (first scan silent)
 *  - evalContainer rule matching (image regex, privileged==true, mountsSock==true)
 *    plumbed through the real pre-detection engine
 *  - honest degradation when no runtime is present
 *  - throwing / garbage exec never propagates out of scan()
 *
 * Same standalone style as tests/agent-netmon.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createContainerMonitor,
  parseDockerPs,
  parseInspect,
  normalizeContainer,
  assessRisks,
  isRootUser,
  mountsRuntimeSock,
  normalizeCap,
} = requireCjs("../agent/exsiem-container.js");
const { createPreDetect } = requireCjs("../agent/exsiem-predetect.js");

// ── Test framework ────────────────────────────────────────────────────────────
let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else       { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = JSON.stringify(a) === JSON.stringify(e);
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// ── Fixture builders ──────────────────────────────────────────────────────────
// One `docker ps --format '{{json .}}'` line per container.
function psLine(o: Record<string, any>) {
  return JSON.stringify({
    ID: o.id, Image: o.image, Names: o.name, Command: o.command || '"/entrypoint"',
    Ports: o.ports || "", State: o.state || "running", Status: o.status || "Up 1 minute",
  });
}
function psOutput(list: Record<string, any>[]) { return list.map(psLine).join("\n") + "\n"; }

// A full inspect object for a container id.
function inspectObj(o: Record<string, any>) {
  return {
    Id: (o.fullId || o.id + "0".repeat(64 - o.id.length)),
    Name: "/" + o.name,
    Image: o.imageId || "sha256:" + "a".repeat(64),
    Config: { Image: o.image, Cmd: o.cmd || ["/entrypoint"], User: o.user !== undefined ? o.user : "" },
    HostConfig: {
      Privileged: !!o.privileged,
      NetworkMode: o.networkMode || "default",
      PidMode: o.pidMode || "",
      Binds: o.binds || null,
      Mounts: o.hcMounts || null,
      CapAdd: o.capAdd || null,
    },
    Mounts: o.mounts || [],
    State: { Status: o.stateStatus || "running", Running: true },
    Created: o.created || "2026-07-03T00:00:00Z",
  };
}
function inspectOutput(list: Record<string, any>[]) { return JSON.stringify(list.map(inspectObj)); }

// A fake runtime harness driven by injected exec. `exec` matches by command
// prefix; `version` fixtures gate which runtime is detected.
interface FakeSys {
  now?: () => number;
  versions?: Record<string, string>;      // runtime -> server version ("" / absent = unreachable)
  ps?: Record<string, string> | string[]; // per-scan ps outputs (array = sequence)
  inspect?: Record<string, string> | string[];
  evalContainer?: (row: any) => any[];
  options?: Record<string, any>;
}
function makeMon(sys: FakeSys) {
  const warnings: string[] = [];
  const execCalls: string[] = [];
  const state: Record<string, number> = {};
  const seq = (val: string | string[], key: string) => {
    if (Array.isArray(val)) {
      const idx = Math.min(state[key] ?? 0, val.length - 1);
      state[key] = (state[key] ?? 0) + 1;
      return val[idx];
    }
    return val;
  };
  const mon = createContainerMonitor({
    now: sys.now || (() => Date.now()),
    log: (m: string) => warnings.push(m),
    evalContainer: sys.evalContainer,
    ...(sys.options || {}),
    exec: (cmd: string) => {
      execCalls.push(cmd);
      const versionMatch = cmd.match(/^(\w+) version /);
      if (versionMatch) return (sys.versions || {})[versionMatch[1]] || "";
      const psMatch = cmd.match(/^(\w+) ps /);
      if (psMatch) return seq((sys.ps as any) ?? "", "ps");
      const inspectMatch = cmd.match(/^(\w+) inspect /);
      if (inspectMatch) return seq((sys.inspect as any) ?? "[]", "inspect");
      return "";
    },
  });
  return { mon, warnings, execCalls };
}
const risks = (r: any) => r.events.filter((e: any) => e.metadata && e.metadata.event === "risky-config");
const lifecycle = (r: any, ev: string) => r.events.filter((e: any) => e.metadata && e.metadata.event === ev);

// ── Section 1: pure parsers + helpers ─────────────────────────────────────────
function testParsers() {
  section("Pure parsers / helpers: ps json, inspect, normalize, risk assessment");

  const ps = parseDockerPs(psOutput([
    { id: "abc123456789", image: "nginx:latest", name: "web", ports: "0.0.0.0:80->80/tcp" },
    { id: "def987654321", image: "redis:7", name: "cache" },
  ]) + "not json\n" + "\n");
  assertEq(ps.length, 2, "parseDockerPs: 2 valid lines parsed, garbage line skipped");
  assertEq({ id: ps[0].id, image: ps[0].image, name: ps[0].name, ports: ps[0].ports },
    { id: "abc123456789", image: "nginx:latest", name: "web", ports: "0.0.0.0:80->80/tcp" },
    "parseDockerPs decodes id/image/name/ports");

  const inspectMap = parseInspect(inspectOutput([{ id: "abc123456789", image: "nginx:latest", name: "web" }]));
  assert(inspectMap.size === 1, "parseInspect returns a Map keyed by full Id");
  assertEq(parseInspect("not json at all").size, 0, "parseInspect: garbage -> empty map (no throw)");
  assertEq(parseInspect("{}").size, 0, "parseInspect: non-array -> empty map");

  // Normalize a privileged, sock-mounting, root container.
  const insp = inspectObj({
    id: "abc123456789", image: "evil:latest", name: "bad", user: "root", privileged: true,
    networkMode: "host", pidMode: "host", binds: ["/var/run/docker.sock:/var/run/docker.sock"],
    capAdd: ["CAP_SYS_ADMIN", "net_admin"],
  });
  const row = normalizeContainer({ id: "abc123456789", image: "evil:latest", name: "bad", ports: "" }, insp, "docker");
  assertEq({ privileged: row.privileged, hostNetwork: row.hostNetwork, hostPid: row.hostPid, mountsSock: row.mountsSock, rootUser: row.rootUser, caps: row.capabilities },
    { privileged: true, hostNetwork: true, hostPid: true, mountsSock: true, rootUser: true, caps: ["SYS_ADMIN", "NET_ADMIN"] },
    "normalizeContainer flattens privileged/host-net/host-pid/sock/root + normalizes caps");

  // isRootUser
  assert(isRootUser("") && isRootUser("0") && isRootUser("root") && isRootUser("0:0") && isRootUser("root:root"), "isRootUser: empty/0/root/0:0/root:root are root");
  assert(!isRootUser("1000") && !isRootUser("nginx") && !isRootUser("1000:1000"), "isRootUser: numeric/named non-zero is NOT root");

  assert(normalizeCap("CAP_SYS_ADMIN") === "SYS_ADMIN" && normalizeCap("sys_ptrace") === "SYS_PTRACE", "normalizeCap strips CAP_ + uppercases");
  assert(mountsRuntimeSock({ HostConfig: { Binds: ["/var/run/docker.sock:/x"] } }), "mountsRuntimeSock detects docker.sock bind");
  assert(mountsRuntimeSock({ Mounts: [{ Source: "/run/docker.sock" }] }), "mountsRuntimeSock detects docker.sock in Mounts[]");
  assert(!mountsRuntimeSock({ HostConfig: { Binds: ["/data:/data"] } }), "mountsRuntimeSock: benign bind -> false");

  // Risk assessment
  const rlist = assessRisks(row).map((x: any) => x.risk).sort();
  assertEq(rlist, ["cap:NET_ADMIN", "cap:SYS_ADMIN", "hostNetwork", "hostPid", "mountsSock", "privileged", "rootUser"].sort(),
    "assessRisks enumerates every risky posture");
  const levels: Record<string, string> = {};
  for (const x of assessRisks(row)) levels[x.risk] = x.level;
  assert(levels["privileged"] === "error" && levels["mountsSock"] === "error" && levels["hostNetwork"] === "error" && levels["hostPid"] === "error", "escape-class risks are error level");
  assert(levels["rootUser"] === "warn" && levels["cap:SYS_ADMIN"] === "error" && levels["cap:NET_ADMIN"] === "warn", "rootUser/NET_ADMIN warn, SYS_ADMIN error");
}

// ── Section 2: runtime detection + fallback ───────────────────────────────────
function testRuntimeDetection() {
  section("Runtime detection order (docker → podman → nerdctl) + fallback");

  // docker present
  const d = makeMon({ versions: { docker: "24.0.5" }, ps: psOutput([{ id: "a1", image: "nginx", name: "web" }]), inspect: inspectOutput([{ id: "a1", image: "nginx", name: "web" }]) });
  const dr = d.mon.scan();
  assert(dr.runtime === "docker", "docker selected when its version probe returns a server version");
  assert(d.execCalls.some((c) => c.startsWith("docker ps")), "docker ps invoked once docker detected");

  // docker unreachable (daemon down -> empty version), podman present
  const p = makeMon({ versions: { docker: "", podman: "4.9.0" }, ps: "", inspect: "[]" });
  const pr = p.mon.scan();
  assert(pr.runtime === "podman", "falls back to podman when docker version probe is empty (daemon down)");
  assert(!p.execCalls.some((c) => c.startsWith("docker ps")), "docker ps NOT invoked when docker unreachable");

  // nerdctl fallback
  const n = makeMon({ versions: { nerdctl: "1.7.0" }, ps: "", inspect: "[]" });
  assert(n.mon.scan().runtime === "nerdctl", "falls back to nerdctl when docker + podman absent");

  // none reachable -> disabled honestly, no events, logged once
  const none = makeMon({ versions: {}, ps: "", inspect: "[]" });
  const nr = none.mon.scan();
  assert(nr.runtime === null && nr.events.length === 0, "no reachable runtime -> disabled (null runtime, zero events)");
  none.mon.scan();
  assert(none.warnings.filter((w) => /no reachable container runtime/.test(w)).length === 1, "no-runtime is logged exactly once across cycles");
  assert(!none.execCalls.some((c) => c.includes(" ps ")), "no ps/inspect attempted when disabled");
}

// ── Section 3: risky-config flags ─────────────────────────────────────────────
function testRiskFlags() {
  section("Risky-config flags: fire on the right posture, silent on a hardened container");

  const risky = { id: "bad1", image: "attacker/tool:latest", name: "danger", user: "root", privileged: true, binds: ["/var/run/docker.sock:/var/run/docker.sock"] };
  const s = makeMon({
    versions: { docker: "24.0.5" },
    ps: psOutput([{ id: "bad1", image: "attacker/tool:latest", name: "danger" }]),
    inspect: inspectOutput([risky]),
  });
  const r = s.mon.scan();
  const fired = risks(r).map((e: any) => e.metadata.risk).sort();
  assertEq(fired, ["mountsSock", "privileged", "rootUser"].sort(), "privileged + docker.sock mount + root user all flag on first scan");
  const priv = risks(r).find((e: any) => e.metadata.risk === "privileged");
  assertEq({ source: priv.source, level: priv.level, category: priv.category, containerId: priv.metadata.containerId, image: priv.metadata.image },
    { source: "container-monitor", level: "error", category: "container", containerId: "bad1", image: "attacker/tool:latest" },
    "risk event shape: container-monitor/error/container + containerId/image metadata");

  // Hardened non-root container fires nothing.
  const hardened = makeMon({
    versions: { docker: "24.0.5" },
    ps: psOutput([{ id: "safe1", image: "distroless/base", name: "app" }]),
    inspect: inspectOutput([{ id: "safe1", image: "distroless/base", name: "app", user: "1000", networkMode: "bridge" }]),
  });
  assertEq(risks(hardened.mon.scan()).length, 0, "hardened non-root, non-privileged container flags NOTHING");

  // Host-net / host-pid / dangerous cap postures.
  const hostns = makeMon({
    versions: { docker: "24.0.5" },
    ps: psOutput([{ id: "hn1", image: "x", name: "hn" }]),
    inspect: inspectOutput([{ id: "hn1", image: "x", name: "hn", user: "1000", networkMode: "host", pidMode: "host", capAdd: ["SYS_PTRACE"] }]),
  });
  const hr = hostns.mon.scan();
  const hfired = risks(hr).map((e: any) => e.metadata.risk).sort();
  assertEq(hfired, ["cap:SYS_PTRACE", "hostNetwork", "hostPid"].sort(), "host network + host pid + SYS_PTRACE cap flag (root suppressed for uid 1000)");
}

// ── Section 4: once-per-(container,risk) suppression ──────────────────────────
function testSuppression() {
  section("Suppression: a risk is reported once per container across cycles");

  const insp = inspectOutput([{ id: "p1", image: "x", name: "p", user: "root", privileged: true }]);
  const ps = psOutput([{ id: "p1", image: "x", name: "p" }]);
  const s = makeMon({ versions: { docker: "24.0.5" }, ps: [ps, ps, ps], inspect: [insp, insp, insp] });
  const r1 = s.mon.scan();
  assert(risks(r1).length === 2, "first scan reports privileged + rootUser once");
  const r2 = s.mon.scan();
  assertEq(risks(r2).length, 0, "second scan of the same unchanged container reports NO risk again (suppressed)");
  const r3 = s.mon.scan();
  assertEq(risks(r3).length, 0, "third scan still suppressed");
}

// ── Section 5: lifecycle new / stopped ────────────────────────────────────────
function testLifecycle() {
  section("Lifecycle: new/stopped diff, first scan seeds silently");

  const a = { id: "c-a", image: "nginx", name: "a" };
  const b = { id: "c-b", image: "redis", name: "b" };
  // Scan 1: {a} (seed). Scan 2: {a,b} -> b started. Scan 3: {b} -> a stopped.
  const s = makeMon({
    versions: { docker: "24.0.5" },
    ps: [psOutput([a]), psOutput([a, b]), psOutput([b])],
    inspect: [
      inspectOutput([{ ...a, user: "1000" }]),
      inspectOutput([{ ...a, user: "1000" }, { ...b, user: "1000" }]),
      inspectOutput([{ ...b, user: "1000" }]),
    ],
  });
  const r1 = s.mon.scan();
  assertEq(lifecycle(r1, "started").length, 0, "first scan seeds the lifecycle baseline silently (no 'started' events)");
  const r2 = s.mon.scan();
  const started = lifecycle(r2, "started");
  assert(started.length === 1 && started[0].metadata.containerId === "c-b", "second scan reports the NEW container (b) as started");
  assertEq({ source: started[0].source, level: started[0].level, category: started[0].category },
    { source: "container-monitor", level: "info", category: "container" }, "started event shape: container-monitor/info/container");
  const r3 = s.mon.scan();
  const stopped = lifecycle(r3, "stopped");
  assert(stopped.length === 1 && stopped[0].metadata.containerId === "c-a", "third scan reports the removed container (a) as stopped");
}

// ── Section 6: pre-detect integration (evalContainer) ─────────────────────────
function testRuleEvaluation() {
  section("Container rule evaluation via the pre-detection engine");

  const pd = createPreDetect({});
  pd.load({ includeDefaults: false, rules: [
    { id: "untrusted-image", name: "Untrusted registry image", target: "container", severity: "high",
      match: { any: [{ field: "image", regex: "^attacker/" }] } },
    { id: "priv-container", name: "Privileged container", target: "container", severity: "critical",
      match: { any: [{ field: "privileged", equals: "true" }] } },
    { id: "sock-mount", name: "Docker socket mounted", target: "container", severity: "critical", mitre: "T1610",
      match: { any: [{ field: "mountsSock", equals: "true" }] } },
  ] });

  const s = makeMon({
    versions: { docker: "24.0.5" },
    evalContainer: (c: any) => pd.evalContainer(c),
    ps: psOutput([{ id: "z1", image: "attacker/tool:latest", name: "z" }]),
    inspect: inspectOutput([{ id: "z1", image: "attacker/tool:latest", name: "z", user: "root", privileged: true, binds: ["/var/run/docker.sock:/var/run/docker.sock"] }]),
  });
  const r = s.mon.scan();
  const dets = r.events.filter((e: any) => e.source === "pre-detection");
  const ids = dets.map((e: any) => e.metadata.ruleId).sort();
  assert(ids.includes("untrusted-image"), "image regex rule fires on the enumerated container");
  assert(ids.includes("priv-container"), "privileged==true rule fires (boolean stringified)");
  assert(ids.includes("sock-mount"), "mountsSock==true rule fires");
  assert(r.counts.ruleMatch >= 3, "rule-match count reflects the container detections");
  const sockDet = dets.find((e: any) => e.metadata.ruleId === "sock-mount");
  assertEq({ target: sockDet.metadata.target, containerId: sockDet.metadata.containerId, image: sockDet.metadata.image, mitre: sockDet.metadata.mitre },
    { target: "container", containerId: "z1", image: "attacker/tool:latest", mitre: "T1610" },
    "container detection metadata carries target + containerId + image + mitre");

  // A benign container matches no container rule.
  const benign = makeMon({
    versions: { docker: "24.0.5" }, evalContainer: (c: any) => pd.evalContainer(c),
    ps: psOutput([{ id: "ok1", image: "library/nginx", name: "ok" }]),
    inspect: inspectOutput([{ id: "ok1", image: "library/nginx", name: "ok", user: "1000" }]),
  });
  assertEq(benign.mon.scan().events.filter((e: any) => e.source === "pre-detection").length, 0, "benign container matches no container rule");
}

// ── Section 7: degradation + resilience ───────────────────────────────────────
function testResilience() {
  section("Resilience: no runtime, throwing exec, garbage output never propagate");

  // Empty ps (runtime up, no containers) -> no rows, no events, no crash.
  const empty = makeMon({ versions: { docker: "24.0.5" }, ps: "\n", inspect: "[]" });
  const er = empty.mon.scan();
  assertEq({ rows: er.rows.length, events: er.events.length }, { rows: 0, events: 0 }, "runtime up but no containers -> zero rows/events");

  // Every exec throws -> scan does not throw, disabled honestly.
  const boom = createContainerMonitor({ log: () => {}, exec: () => { throw new Error("exec exploded"); } });
  let threw = false; let res: any = null;
  try { res = boom.scan(); } catch { threw = true; }
  assert(!threw, "scan() does not throw when exec always throws");
  assert(res.runtime === null && res.events.length === 0, "all-throwing exec -> disabled, zero events");

  // Garbage ps/inspect output never crashes and yields nothing.
  const garbage = makeMon({ versions: { docker: "24.0.5" }, ps: "\x00<<not json>>\nrandom\n", inspect: "not-json-array" });
  threw = false;
  try { res = garbage.mon.scan(); } catch { threw = true; }
  assert(!threw, "scan() does not throw on garbage ps/inspect output");
  assertEq(res.rows.length, 0, "garbage ps output yields no rows");

  // A container that inspect cannot resolve still enumerates (degraded row).
  const degraded = makeMon({ versions: { docker: "24.0.5" }, ps: psOutput([{ id: "u1", image: "nginx", name: "u" }]), inspect: "[]" });
  const dr = degraded.mon.scan();
  assert(dr.rows.length === 1 && dr.rows[0].privileged === false, "unresolvable inspect -> degraded row (config-unknown), still enumerated");

  // A throwing evalContainer is isolated: enumeration + risk flags still work.
  const s = makeMon({
    versions: { docker: "24.0.5" },
    evalContainer: () => { throw new Error("rule engine boom"); },
    ps: psOutput([{ id: "e1", image: "x", name: "e" }]),
    inspect: inspectOutput([{ id: "e1", image: "x", name: "e", user: "root", privileged: true }]),
  });
  let r2: any;
  try { r2 = s.mon.scan(); } catch { r2 = null; }
  assert(r2 !== null, "a throwing evalContainer does not crash the scan");
  assert(risks(r2).length >= 1, "risk flags still work when rule eval throws");
}

// ── Runner ────────────────────────────────────────────────────────────────────
function main() {
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Agent Container / Docker Runtime Monitor Tests");
  console.log("═══════════════════════════════════════════════════════════════");
  try {
    testParsers();
    testRuntimeDetection();
    testRiskFlags();
    testSuppression();
    testLifecycle();
    testRuleEvaluation();
    testResilience();
  } catch (err: any) {
    console.error(`\n💥 Test crashed: ${err.message}`);
    console.error(err.stack);
    process.exit(2);
  }
  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════════════════");
  if (failures.length > 0) {
    console.log("\nFailed assertions:");
    failures.forEach((f) => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ All agent container tests passed!");
  process.exit(0);
}
main();
