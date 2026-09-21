/**
 * A reachability check must not claim more than it proved.
 *
 * WHY IT EXISTS. Everything else in this area decides what address to hand an
 * endpoint (server/lib/installerBaseUrl.ts). Nothing asked whether it works, so
 * the first evidence an operator got was an agent that never appeared on the
 * Agents page — days later, with no way to tell a wrong address from a closed
 * port from a firewall from an agent nobody started.
 *
 * WHY IT IS EASY TO GET WRONG. The tempting version probes something and prints
 * a green tick, which converts "I don't know" into "someone checked". This host
 * can prove exactly one thing by probing — that its socket is open on the
 * address it advertises — and cannot prove, by any amount of probing, that a
 * different machine can route to it. The only evidence for that is a request
 * that already arrived.
 *
 * So the assertions below are as much about what the report REFUSES to say as
 * about what it reports.
 *
 * Usage: npx tsx tests/reachability-check.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const { checkReachability } = await import("../server/lib/reachabilityCheck");

function fakeReq(host: string, headers: Record<string, string> = {}) {
  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;
  return {
    protocol: "http",
    headers: lower,
    get: (n: string) => (n.toLowerCase() === "host" ? host : lower[n.toLowerCase()]),
  } as any;
}
const answers = async () => ({ ok: true, status: 200, detail: "HTTP 200" });
const silent = async () => ({ ok: false, detail: "ECONNREFUSED" });
const NEVER = { total: 0, lastSeen: null };
/**
 * A single-homed host, passed to every check below that is not ABOUT being
 * multi-homed.
 *
 * Without it these tests inherit whatever addresses the machine running them
 * happens to hold, and the multi-network finding turns `worst` to "warn" on a
 * developer's laptop with Docker or Wi-Fi up while passing on a single-NIC CI
 * runner. That is a gate that fails for a reason having nothing to do with the
 * code — and a gate that cries wolf gets deleted. A test states the host it is
 * describing.
 */
const SINGLE_HOMED = [
  { address: "192.168.1.133", iface: "eth0", originClass: "private-lan" as const, rank: 1, netmask: "255.255.255.0" },
];
const find = (r: any, id: string) => r.findings.find((f: any) => f.id === id);

const savedBase = process.env.PUBLIC_BASE_URL;
process.env.PUBLIC_BASE_URL = "https://siem.example.com";

console.log("\n=== a socket that does not answer is a failure, and says what to do ===");
{
  const r = await checkReachability(fakeReq("siem.example.com"), NEVER, { probe: silent, own: SINGLE_HOMED });
  const bound = find(r, "bound");
  ok(bound?.state === "fail", "a refused connection to our own advertised address fails the check");
  ok(/ECONNREFUSED/.test(bound?.evidence ?? ""), "…and the evidence is the actual error, not a paraphrase");
  ok(/0\.0\.0\.0|HOST|firewall/i.test(bound?.remedy ?? ""),
    "…with a remedy naming the three things that cause it: the bind address, the port, the local firewall");
  ok(r.worst === "fail", "the overall verdict takes the worst finding");
}

console.log("\n=== a socket that answers proves the bind, and says so — and no more ===");
{
  const r = await checkReachability(fakeReq("siem.example.com"), NEVER, { probe: answers, own: SINGLE_HOMED });
  const bound = find(r, "bound");
  ok(bound?.state === "ok", "a reachable own-address probe passes");
  ok(/does NOT prove/i.test(bound?.evidence ?? ""),
    "…and states, in the evidence, that it does not prove another machine can route here");
  ok(/switch|VLAN|security group|firewall/i.test(bound?.evidence ?? ""),
    "…naming what it cannot see, so the gap is a stated limit rather than an omission");
}

console.log("\n=== with nothing having arrived, the verdict is 'unknown', not 'ok' ===");
{
  const r = await checkReachability(fakeReq("siem.example.com"), NEVER, { probe: answers, own: SINGLE_HOMED });
  const agents = find(r, "agents");
  ok(agents?.state === "unknown",
    "a green self-probe and zero agents is UNKNOWN — the probe never left this machine");
  ok(r.worst === "unknown", "…so the overall verdict is not ok either");
  ok(/never checked in|No endpoint/i.test(agents?.summary ?? ""), "…and the summary says exactly why");
}

console.log("\n=== registered agents that never arrived are a failure, not a blank ===");
{
  const r = await checkReachability(fakeReq("siem.example.com"), { total: 12, lastSeen: null }, { probe: answers, own: SINGLE_HOMED });
  const agents = find(r, "agents");
  ok(agents?.state === "fail", "twelve agents and no heartbeat at all is a failure");
  ok(/12/.test(agents?.summary ?? ""), "…and the count is in the summary, because scale is the point");
}

console.log("\n=== a recent check-in is the only 'ok' that came from off this machine ===");
{
  const fresh = await checkReachability(
    fakeReq("siem.example.com"), { total: 3, lastSeen: new Date(Date.now() - 60_000) }, { probe: answers, own: SINGLE_HOMED });
  const a = find(fresh, "agents");
  ok(a?.state === "ok", "a heartbeat a minute ago passes");
  ok(/OFF this machine/i.test(a?.evidence ?? ""),
    "…and is labelled as the one piece of evidence that did not come from here");
  ok(fresh.worst === "ok", "with the address, the bind and an arrival all good, the verdict is ok");

  const stale = await checkReachability(
    fakeReq("siem.example.com"), { total: 3, lastSeen: new Date(Date.now() - 6 * 3_600_000) }, { probe: answers, own: SINGLE_HOMED });
  ok(find(stale, "agents")?.state === "warn", "six hours of silence is a warning");
  ok(/hour/.test(find(stale, "agents")?.summary ?? ""), "…that says how long");
}

console.log("\n=== the address finding tracks the resolver's own verdict ===");
{
  process.env.PUBLIC_BASE_URL = "http://127.0.0.1:5000";
  const r = await checkReachability(fakeReq("127.0.0.1:5000"), NEVER, { probe: answers, own: SINGLE_HOMED });
  const addr = find(r, "address");
  ok(addr?.state === "fail", "an advertised loopback address fails, even though it answers locally");
  ok(/this machine/i.test(addr?.summary ?? ""), "…and says what it actually means to an endpoint");
  // This is the trap the whole module exists to avoid: the probe SUCCEEDS here,
  // because dialling 127.0.0.1 from this host of course works.
  ok(find(r, "bound")?.state === "ok" && r.worst === "fail",
    "a successful probe of a loopback address does not rescue the verdict");

  process.env.PUBLIC_BASE_URL = "http://siem.example.com";
  const plain = await checkReachability(fakeReq("siem.example.com"), NEVER, { probe: answers, own: SINGLE_HOMED });
  ok(find(plain, "address")?.state === "warn", "a plain-HTTP address is a warning, not a pass");

  process.env.PUBLIC_BASE_URL = "https://siem.example.com";
}

console.log("\n=== the probe is honest about its own TLS shortcut ===");
{
  const src = readFileSync(join(ROOT, "server", "lib", "reachabilityCheck.ts"), "utf8");
  ok(/rejectUnauthorized: false/.test(src), "the self-probe does not verify our own certificate");
  const at = src.indexOf("rejectUnauthorized: false");
  ok(/SAN|certificate/i.test(src.slice(Math.max(0, at - 600), at)),
    "…and the reason is written down: a LAN IP is rarely in our own SAN list, and this check asks whether the socket answers, not whether the name matches");
  ok(!/rejectUnauthorized:\s*false/.test(readFileSync(join(ROOT, "server", "lib", "installerBaseUrl.ts"), "utf8")),
    "…and that shortcut stayed in the probe, not in anything agents rely on");
}

console.log("\n=== it is wired where an operator will find it ===");
{
  const routes = readRouteSource();
  const at = routes.indexOf('app.get("/api/system/reachability"');
  ok(at > 0, "the route exists");
  const block = routes.slice(at, at + 2500);
  ok(block.includes("requireAdmin"), "…admin-only: it names this host's addresses and fleet-wide contact");
  ok(block.includes("checkReachability("), "…and delegates to the checker rather than re-deciding");
  ok(/last_heartbeat_at/.test(block), "…feeding it real agent contact, which is the only external evidence");
  ok(/epoch/.test(block), "…and not counting the COALESCE filler as a contact");

  const page = readFileSync(join(ROOT, "client", "src", "pages", "system-health.tsx"), "utf8");
  ok(page.includes("/api/system/reachability"), "System Health reads it");
  ok(page.includes("card-reachability"), "…and renders a panel for it");
  ok(page.includes("f.evidence"), "…showing the evidence, not just the verdict");
  ok(/cannot prove/i.test(page), "…and repeating the limit on the page, where the operator is");
}

console.log("\n=== a host on two networks is told so, because nothing else will tell it ===");
{
  // The live install's actual shape: the LAN the agents are on, and a hotspot
  // behind its own NAT with no route back. Everything a operator would check
  // looks healthy — service up, port open, local probe green — and the agents
  // on the far side simply never appear.
  const SPLIT = [
    { address: "192.168.1.133", iface: "enp3s0", originClass: "private-lan" as const, rank: 1, netmask: "255.255.255.0" },
    { address: "192.168.12.191", iface: "wlp3s0", originClass: "private-lan" as const, rank: 1, netmask: "255.255.255.0" },
  ];
  process.env.PUBLIC_BASE_URL = "https://192.168.1.133:5000";
  // Fresh agent contact and a green probe, deliberately: every OTHER finding in
  // this report is "ok", so if the split does not register the report reads
  // clean while half a fleet is unreachable. That is the state this exists for.
  const HEALTHY = { total: 3, lastSeen: new Date() };
  const r = await checkReachability(fakeReq("192.168.1.133:5000"), HEALTHY, { probe: answers, own: SPLIT });
  const net = find(r, "networks");
  ok(net, "the split is reported as its own finding");
  ok(net?.state === "warn",
    "…as a warning, never a failure — two networks is ordinary, and whether they route is not knowable from here");
  ok(/192\.168\.1\.0\/24/.test(net?.evidence ?? "") && /192\.168\.12\.0\/24/.test(net?.evidence ?? ""),
    "…naming both networks in CIDR, so an operator can compare them to their endpoints at a glance");
  ok(/192\.168\.12\.191/.test(net?.evidence ?? "") && /wlp3s0/.test(net?.evidence ?? ""),
    "…and the address and interface on the side that is NOT being advertised");
  ok(/←|given/.test(net?.evidence ?? ""), "…marking which of them endpoints actually receive");
  ok(/PUBLIC_BASE_URL/.test(net?.remedy ?? ""), "…with the setting that overrides the choice");

  // The health probe passed and the address is routable, so without this
  // finding the whole report reads green while half the fleet is unreachable.
  ok(r.findings.filter((f: any) => f.id !== "networks").every((f: any) => f.state === "ok"),
    "every other finding is green — the split is the only thing wrong");
  ok(r.worst === "warn", "…and that alone is enough to stop the report reading as healthy");

  // One network, which is nearly every install: no finding, no noise. A check
  // that fires on every healthy host is a check people learn to ignore.
  const ONE = [SPLIT[0]];
  const q = await checkReachability(fakeReq("192.168.1.133:5000"), HEALTHY, { probe: answers, own: ONE });
  ok(!find(q, "networks"), "a single-homed host raises nothing");

  // Two addresses on the SAME network (an alias, a second DHCP lease) is not a
  // split — both are reachable from the same place.
  const ALIAS = [
    SPLIT[0],
    { address: "192.168.1.200", iface: "enp3s0:1", originClass: "private-lan" as const, rank: 1, netmask: "255.255.255.0" },
  ];
  const a = await checkReachability(fakeReq("192.168.1.133:5000"), HEALTHY, { probe: answers, own: ALIAS });
  ok(!find(a, "networks"), "two addresses on one network are not a split, and are not reported as one");
}

if (savedBase === undefined) delete process.env.PUBLIC_BASE_URL;
else process.env.PUBLIC_BASE_URL = savedBase;

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`  - ${f}`);
  process.exit(1);
}
