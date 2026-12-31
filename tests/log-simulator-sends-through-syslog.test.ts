/** ExSIEM — release regression test. */
/**
 * The Log Simulator page sends what ./generate_seclogs sends, through the
 * syslog listener, and a "past days" run lands in the past.
 *
 * server/logSimulator.ts runs the CLI's own event families and campaigns
 * (tools/lib/seclog-events.mjs) and writes them to the server's syslog
 * listener over TCP. This points it at a stand-in listener and reads what
 * arrives:
 *
 *   1. requests outside the limits are refused (the CLI's 100 EPS ceiling, at
 *      most 7 days, known families and campaigns only);
 *   2. a backfill run: every line carries a syslog header with a time inside
 *      the chosen window, the times cover the window rather than bunching at
 *      "now", no line arrives bare (a syslog receiver files a bare line at its
 *      arrival time — measured: a CloudTrail record and a web access line sent
 *      bare landed at "now"), and the campaigns are in it;
 *   3. the log-type filter holds: DNS only means DNS only;
 *   4. a live run streams at the current time, one run at a time, and stops
 *      when asked;
 *   5. a listener that is not there is reported, not silently "sent";
 *   6. the CLI and the page share one generator, and the page and its routes
 *      are wired, admin-only, with the tenant check on start.
 *
 * That the lines then parse, keep their past time and raise alerts was
 * measured against a running server (3,172 events over 3 days: all filed,
 * spread over the 3 days, IOC and correlation alerts and 18 offenses); that
 * needs a database and is not repeated here.
 *
 * Run: npx tsx tests/log-simulator-sends-through-syslog.test.ts
 */
import net from "node:net";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { AddressInfo } from "node:net";

// The module pulls in the server's storage layer; it needs these set, not
// reachable. Forced, not defaulted: a run starts by registering the simulated
// devices as Log Sources rows, and against a real database that would leave
// rows behind for every developer who runs this with DATABASE_URL exported.
process.env.DATABASE_URL = "postgresql://none:none@127.0.0.1:1/none";
process.env.SESSION_SECRET ??= "log-simulator-test-session-secret";
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// A stand-in syslog listener: newline-framed TCP, like the real one.
// `from` records the address each line arrived from — what a SIEM tells log
// sources apart by.
async function listener(): Promise<{ port: number; lines: string[]; from: string[]; close: () => void }> {
  const lines: string[] = [];
  const from: string[] = [];
  const srv = net.createServer((s) => {
    let buf = "";
    s.on("data", (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf("\n")) >= 0) { lines.push(buf.slice(0, i)); from.push(s.remoteAddress ?? ""); buf = buf.slice(i + 1); }
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  return { port: (srv.address() as AddressInfo).port, lines, from, close: () => srv.close() };
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** The event time a syslog receiver reads from the header, or null for a bare line. */
function headerTime(line: string, ref: number): number | null {
  const m5424 = /^<\d+>1 (\S+) /.exec(line);
  if (m5424) return Date.parse(m5424[1]);
  const m3164 = /^<\d+>([A-Z][a-z]{2}) ([ \d]\d) (\d\d):(\d\d):(\d\d) /.exec(line);
  if (m3164) {
    const year = new Date(ref).getFullYear();
    let t = new Date(year, MONTHS.indexOf(m3164[1]), +m3164[2], +m3164[3], +m3164[4], +m3164[5]).getTime();
    if (t > ref + 86400_000) t = new Date(year - 1, MONTHS.indexOf(m3164[1]), +m3164[2], +m3164[3], +m3164[4], +m3164[5]).getTime();
    return t;
  }
  return null;
}

const sim = await import("../server/logSimulator");
type Cfg = Parameters<typeof sim.startSimulation>[0];
const base = (over: Record<string, unknown>): Cfg => {
  const r = sim.parseSimConfig(over);
  if (!r.ok) throw new Error(r.error);
  return r.config;
};
async function waitDone(timeoutMs: number) {
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) {
    if (!sim.simulatorStatus().running) return sim.simulatorStatus().run!;
    await sleep(100);
  }
  throw new Error("the run did not finish in time");
}

/** A line only an attack campaign writes (tools/lib/seclog-estate.mjs ESTATE_CAMPAIGNS). */
const CAMPAIGN_MARK = /system\.push\.send_factor_verify_push|INVALID_CREDENTIALS|,GLOBALPROTECT,|ssl-login-fail|deny-inbound-default|sqlmap|"TicketEncryptionType":"0x17"|AttachUserPolicy|FileDownloaded|tcp_syn_flood|16 \(TXT\)|vssadmin|PSEXESVC/;

try {
  console.log("\n── 1. limits ──");
  {
    const bad = (b: Record<string, unknown>) => !sim.parseSimConfig(b).ok;
    ok(bad({ mode: "live", eps: 101 }) && !bad({ mode: "live", eps: 100 }), "live: more than 100 events a second is refused (the CLI's ceiling), 100 is allowed");
    ok(bad({ mode: "live", durationSec: 7 * 86400 + 1 }) && !bad({ mode: "live", durationSec: 7 * 86400 }), "live: up to seven days, not longer");
    ok(bad({ mode: "backfill", days: 8 }) && !bad({ mode: "backfill", days: 7 }) && bad({ mode: "backfill", days: 0 }), "backfill: 1–7 days");
    ok(bad({ mode: "backfill", events: 200_001 }) && bad({ mode: "backfill", events: 10 }), "backfill: the event count is bounded");
    ok(bad({ families: ["nope"] }) && bad({ families: [] }) && bad({ campaigns: ["nope"] }) && bad({ mode: "replay" }),
      "unknown log types, campaigns and modes are refused, and at least one log type is needed");
  }

  console.log("\n── 2. a backfill run lands in the past ──");
  {
    const l = await listener();
    process.env.SYSLOG_TCP_PORT = String(l.port);
    const t0 = Date.now();
    const r = await sim.startSimulation(base({ mode: "backfill", days: 3, events: 600, campaignCount: 6, seed: 5 }), { tenantId: "default", userId: null });
    ok(r.ok, `the run starts${r.ok ? "" : `: ${(r as any).error}`}`);
    const run = await waitDone(30_000);
    await sleep(300);
    l.close();
    const times = l.lines.map((x) => headerTime(x, t0));
    const bare = l.lines.filter((_, i) => times[i] === null);
    ok(run.state === "finished" && l.lines.length === run.sent && run.sent >= 600, `every event sent arrived (${l.lines.length} of ${run.sent})`);
    ok(bare.length === 0, `no line arrives without a syslog header${bare.length ? `: ${bare[0].slice(0, 80)}` : ""}`);
    const lo = t0 - 3 * 86400_000 - 60_000, hi = Date.now() + 120_000;
    const outside = times.filter((t) => t !== null && (t < lo || t > hi));
    ok(outside.length === 0, `every header time is inside the 3-day window (${outside.length} outside)`);
    const days = new Set(times.map((t) => Math.floor(((t ?? 0) - lo) / 86400_000)));
    const older = times.filter((t) => (t ?? 0) < t0 - 2 * 86400_000).length;
    ok(days.size >= 3 && older > 100, `the times cover the window, not just now (${days.size} day buckets, ${older} older than two days)`);
    // Each product's own record, framed the way a collector relays it and
    // naming its device — never the "exsiem-sim" placeholder.
    ok(l.lines.some((x) => /^<134>1 \S+ okta okta-system-log - - - \{"uuid"/.test(x))
       && l.lines.some((x) => /^<14>[A-Z][a-z]{2} [ \d]\d [\d:]{8} pa-edge-01 1,\d{4}\/\d\d\/\d\d [\d:]{8},\d+,TRAFFIC,/.test(x))
       && l.lines.some((x) => / web-0\d nginx: \S+ - - \[/.test(x))
       && !l.lines.some((x) => / exsiem-sim /.test(x)),
      "vendor records arrive in their own format with a header naming their device (Okta JSON, PAN-OS CSV, nginx)");
    ok(run.campaigns === 6 && l.lines.filter((x) => CAMPAIGN_MARK.test(x)).length > 20,
      `the campaigns are in the stream (${run.campaigns})`);
    // Each device as its own log source: its lines arrive from its own address.
    const hostOf = (x: string) => (/^<\d+>1 \S+ (\S+) /.exec(x) ?? /^<\d+>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d (\S+) /.exec(x))?.[1] ?? "?";
    const devicesAt = new Map<string, Set<string>>();
    l.lines.forEach((x, i) => { const set = devicesAt.get(l.from[i]) ?? new Set(); set.add(hostOf(x)); devicesAt.set(l.from[i], set); });
    const shared = [...devicesAt.values()].filter((set) => set.size > 1).length;
    ok(devicesAt.size >= 20 && shared === 0 && [...devicesAt.keys()].every((a) => /^127\.77\.0\.\d+$/.test(a)),
      `each device's lines arrive from its own address (${devicesAt.size} addresses, ${shared} carrying more than one device)`);
    ok(run.sources?.perDevice === true && run.sources.devices >= 20, `the run reports its devices as separate sources (${JSON.stringify(run.sources)})`);
  }

  console.log("\n── 3. the log-type filter ──");
  {
    const l = await listener();
    process.env.SYSLOG_TCP_PORT = String(l.port);
    const r = await sim.startSimulation(base({ mode: "backfill", days: 1, events: 200, families: ["dns"], campaigns: [] }), { tenantId: "default", userId: null });
    ok(r.ok, "the run starts");
    await waitDone(30_000);
    await sleep(300);
    l.close();
    ok(l.lines.length === 200 && l.lines.every((x) => / umbrella umbrella-dns /.test(x)), `DNS (Cisco Umbrella) only: ${l.lines.filter((x) => !/ umbrella-dns /.test(x)).length} other lines`);
  }

  console.log("\n── 4. a live run ──");
  {
    const l = await listener();
    process.env.SYSLOG_TCP_PORT = String(l.port);
    const t0 = Date.now();
    const r = await sim.startSimulation(base({ mode: "live", eps: 50, durationSec: 60 }), { tenantId: "default", userId: null });
    ok(r.ok, "the run starts");
    const again = await sim.startSimulation(base({ mode: "live" }), { tenantId: "default", userId: null });
    ok(!again.ok && (again as any).status === 409, "a second run is refused while one runs");
    await sleep(2000);
    ok(sim.stopSimulation(), "stop is accepted");
    const run = await waitDone(10_000);
    await sleep(300);
    l.close();
    ok(run.state === "stopped" && run.sent >= 60 && run.sent <= 160, `it streamed at about the chosen rate, then stopped (${run.sent} in ~2 s at 50/s)`);
    const stale = l.lines.map((x) => headerTime(x, t0)).filter((t) => t === null || Math.abs(t - t0) > 60_000);
    ok(stale.length === 0, "every live event is stamped with the current time");
  }

  console.log("\n── 5. no listener ──");
  {
    const l = await listener();
    const port = l.port;
    l.close();
    await sleep(100);
    process.env.SYSLOG_TCP_PORT = String(port);
    const r = await sim.startSimulation(base({ mode: "live" }), { tenantId: "default", userId: null });
    ok(!r.ok && (r as any).status === 503 && /syslog listener/.test((r as any).error) && !sim.simulatorStatus().running,
      "a closed listener is reported as such, and nothing is left running");
  }

  console.log("\n── 6. one generator, wired and admin-only ──");
  {
    const cli = readFileSync(join(ROOT, "tools/seclog-generator.mjs"), "utf8");
    ok(/from "\.\/lib\/seclog-events\.mjs"/.test(cli) && !/function evFirewall|function campSshBruteForce/.test(cli),
      "the CLI imports the shared event module and keeps no copy of its own");
    const routes = readFileSync(join(ROOT, "server/routes/logSimulator.ts"), "utf8");
    const decl = [...routes.matchAll(/app\.(get|post)\("(\/api\/log-simulator[^"]*)",([^)]*?)asyncHandler\(async/g)];
    ok(decl.length === 3 && decl.every((d) => /isAuthenticated/.test(d[3]) && /requireAdmin/.test(d[3]) && /tenantIsolation/.test(d[3]))
      && /asyncHandler\(enforceTenantIsolation\)/.test(routes),
      "all three routes are signed-in, admin-only and tenant-isolated");
    ok(/configTenantId\(req\) !== landing/.test(routes) && /status\(403\)/.test(routes),
      "start refuses an admin of a tenant other than the one the logs land in");
    ok(/registerLogSimulatorRoutes\(app\)/.test(readFileSync(join(ROOT, "server/routes.ts"), "utf8")), "the routes are registered");
    const app = readFileSync(join(ROOT, "client/src/App.tsx"), "utf8");
    const nav = readFileSync(join(ROOT, "client/src/lib/navigation.ts"), "utf8");
    const page = readFileSync(join(ROOT, "client/src/pages/log-simulator.tsx"), "utf8");
    const sources = readFileSync(join(ROOT, "client/src/pages/log-sources.tsx"), "utf8");
    ok(/path="\/log-simulator"/.test(app) && /href: "\/log-simulator", minRole: "admin", requires: "admin", hidden: true/.test(nav) && /RoleGuard minimum="admin"/.test(page)
      && /\{isAdmin && <TabsTrigger value="test-logs"/.test(sources) && /<LogSimulatorTab \/>/.test(sources) && /<LogSimulatorPage embedded \/>/.test(page),
      "admins get it as the Test logs tab of Log Sources (the same screen, without its page header), at /log-simulator, and from search");
    const readme = readFileSync(join(ROOT, "README.md"), "utf8");
    ok(/Log Simulator/.test(readme) && /generate_seclogs/.test(readme), "README tells people it exists");
  }
} finally {
  delete process.env.SYSLOG_TCP_PORT;
}

console.log(`\n  Log Simulator: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
process.exit(0);
