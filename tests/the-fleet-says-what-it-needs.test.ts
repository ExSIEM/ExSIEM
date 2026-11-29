/** ExSIEM — release regression test. */
/**
 * Every node's capacity figures, read together: more nodes, bigger nodes, or
 * the database?
 *
 * Each node says whether IT needs to grow. An operator of several nodes behind
 * one database has a different question, and two of its three answers are
 * ones that adding nodes does nothing for — so a fleet view that only counted
 * unhappy nodes and said "add more" would be wrong half the time.
 *
 * WHAT IS PINNED
 *   1. Per node: the same advice the node gives about itself, from its row.
 *   2. The conclusion:
 *        - most nodes short of CPU            → the fleet needs more nodes;
 *        - a few short, the rest with room    → load is uneven; more nodes
 *                                               will not fix it;
 *        - any node short of memory           → every node needs more; more
 *                                               nodes will NOT help — and this
 *                                               is said even when CPU is short
 *                                               too;
 *        - ingest behind with CPU to spare    → the database is the limit;
 *        - one node                           → it speaks as "this server";
 *        - no rows                            → not yet measured, never fine.
 *   3. The fleet's own trend: a rising average load is "needs more nodes in
 *      about N weeks"; rising memory says more nodes will not help.
 *   4. On the database: each node's NEWEST row within two hours is the fleet;
 *      a node silent for longer has left it.
 *   5. It is a maintenance check, an admin route, and a table on System Health.
 *
 * Run: npx tsx --env-file=.env tests/the-fleet-says-what-it-needs.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

process.env.EXSIEM_OFFLINE ??= "true";
const f = await import("../server/growthFleet");
const h = await import("../server/growthHistory");

const row = (node: string, over: Partial<{ busyPct: number; busyAvgPct: number; heapPct: number; rssMb: number; memLimitMb: number; laggingPct: number; workers: number; cores: number }> = {}) =>
  f.nodeAdvice({ node, hour: new Date().toISOString(), busyPct: 0, busyAvgPct: 20, heapPct: 30, rssMb: 4_000, memLimitMb: 16_000, laggingPct: 0, workers: 4, cores: 4, ...over });
const calm = (n: string) => row(n);
const hot = (n: string) => row(n, { busyPct: 80, busyAvgPct: 92 });
const full = (n: string) => row(n, { rssMb: 15_000 });
const behind = (n: string) => row(n, { laggingPct: 60 });

console.log("\n1. each node, as it sees itself");
{
  ok(calm("a").needs.length === 0 && hot("a").needs.join() === "cpu" && full("a").needs.join() === "memory" && behind("a").needs.join() === "ingest", "a node's row gives the advice the node gives about itself");
  ok(row("a", { busyPct: 80, rssMb: 15_000, laggingPct: 60 }).needs.join() === "cpu,memory,ingest", "…for every resource it is short of");
}

console.log("\n2. the conclusion");
{
  const none = f.adviseFleet([]);
  ok(none.level === "measuring" && /Not yet measured/.test(none.headline) && none.moreNodesHelp === null, "no node has reported: not yet measured — not \"the fleet has room\"");

  const most = f.adviseFleet([hot("n1"), hot("n2"), calm("n3")]);
  ok(most.level === "act" && /The fleet needs more nodes/.test(most.headline) && most.moreNodesHelp === true && /2 of 3 nodes are short of CPU \(n1, n2\)/.test(most.evidence) && /maxReplicas/.test(most.action), `two of three short of CPU: "${most.headline}", and it names the autoscaler's maximum`);
  ok(f.adviseFleet([hot("n1"), calm("n2")]).moreNodesHelp === true, "exactly half counts as most");

  const uneven = f.adviseFleet([hot("n1"), calm("n2"), calm("n3"), calm("n4")]);
  ok(uneven.level === "act" && /uneven/.test(uneven.headline) && uneven.moreNodesHelp === false && /load balancer/.test(uneven.action) && /1 of 4 nodes is short of CPU \(n1\)/.test(uneven.evidence), `one of four short, the rest with room: "${uneven.headline}" — look at the balancer before adding nodes`);

  const mem = f.adviseFleet([full("n1"), full("n2"), calm("n3")]);
  ok(mem.level === "act" && /adding nodes will not help/.test(mem.headline) && mem.moreNodesHelp === false && /every tenant's detection rules/.test(mem.evidence) && /memory limit/.test(mem.action), `nodes short of memory: "${mem.headline}", with the reason`);
  const both = f.adviseFleet([row("n1", { busyPct: 80, rssMb: 15_000 }), row("n2", { busyPct: 80, rssMb: 15_000 })]);
  ok(/adding nodes will not help/.test(both.headline) && both.moreNodesHelp === false && both.needing.cpu.length === 2, "short of memory AND CPU: memory is said first — \"add nodes\" over it would be wrong advice (the CPU shortage is still listed)");

  const db = f.adviseFleet([behind("n1"), behind("n2"), calm("n3")]);
  ok(db.level === "act" && /database is the limit/.test(db.headline) && db.moreNodesHelp === false && /None were lost/.test(db.evidence) && /More nodes would send it more to write/.test(db.action), `ingest behind while CPU has room: "${db.headline}"`);
  const busyBehind = f.adviseFleet([row("n1", { busyPct: 80, laggingPct: 60 }), row("n2", { busyPct: 80, laggingPct: 60 })]);
  ok(/needs more nodes/.test(busyBehind.headline) && busyBehind.moreNodesHelp === true, "ingest behind because the nodes are flat out is a CPU answer, not a database one");

  const one = f.adviseFleet([hot("solo")]);
  ok(/This server needs more CPU/.test(one.headline) && !/fleet/.test(one.headline) && one.nodes === 1 && /cores|node|CLUSTER_WORKERS/.test(one.action), `a fleet of one speaks as "this server", with that node's own fix — "${one.headline}"`);
  ok(/This server needs more memory/.test(f.adviseFleet([full("solo")]).headline) && /This server has room/.test(f.adviseFleet([calm("solo")]).headline), "…for memory and for having room too");

  const fine = f.adviseFleet([calm("n1"), calm("n2")]);
  ok(fine.level === "fine" && /The fleet has room/.test(fine.headline) && fine.action === "" && /Across 2 nodes: 20% busy on average, 7\.8 GB of 31\.3 GB/.test(fine.evidence), "nobody short: the fleet has room, with the figures");
  ok(/n1, n2, n3 and 2 more/.test(f.adviseFleet([hot("n1"), hot("n2"), hot("n3"), hot("n4"), hot("n5")]).evidence), "a long list of nodes is cut to three and a count");
}

console.log("\n3. the fleet's trend");
{
  const days = (n: number, busy0: number, busyPerDay: number, mem0: number, memPerDay: number) => Array.from({ length: n }, (_, i) => ({ day: 20_000 + i, busyAvgPct: busy0 + busyPerDay * i, memPct: mem0 + memPerDay * i }));
  const two = [calm("n1"), calm("n2")];
  const cpuSoon = f.adviseFleet(two, f.fleetTrends(days(10, 30, 4, 30, 0)));   // 66 now; 80; 4/day → 4 days
  ok(cpuSoon.level === "act" && /needs more nodes within about 4 days/.test(cpuSoon.headline) && cpuSoon.moreNodesHelp === true && /rising by 4\.0 points a day/.test(cpuSoon.evidence), `room now, load rising: "${cpuSoon.headline}" — an alert`);
  const cpuLater = f.adviseFleet(two, f.fleetTrends(days(10, 30, 1, 30, 0)));  // 39 now; 41 to go; 41 days
  ok(cpuLater.level === "watch" && /needs more nodes in about 6 weeks/.test(cpuLater.headline), `six weeks out: worth watching — "${cpuLater.headline}"`);
  const memSoon = f.adviseFleet(two, f.fleetTrends(days(10, 30, 0, 40, 4)));   // 76 now; 85; 4/day → 3 days
  ok(memSoon.level === "act" && /more memory on every node within about 3 days/.test(memSoon.headline) && memSoon.moreNodesHelp === false && /more nodes will not help/.test(memSoon.action), `memory rising: "${memSoon.headline}" — and that more nodes will not help`);
  const flat = f.adviseFleet(two, f.fleetTrends(days(10, 30, 0, 30, 0)));
  ok(flat.level === "fine" && (flat.evidence.match(/No upward trend over the last 10 days/g) ?? []).length === 2, "steady: the fleet has room, and there is no upward trend in load or memory");
  ok(/needs 7 days of history/.test(f.adviseFleet(two, f.fleetTrends(days(3, 30, 9, 30, 9))).evidence) && f.adviseFleet(two, f.fleetTrends(days(3, 30, 9, 30, 9))).level === "fine", "three days of history claims no trend");
  // Several nodes' hours in one day: the day's peak hour of the fleet average.
  const t = f.fleetTrends([...days(10, 30, 4, 30, 0), ...days(10, 5, 0, 5, 0)]);
  ok(t.cpu.status === "rising" && Math.abs((t.cpu as any).perDay - 4) < 0.01, "a day is its peak hour, not its quiet ones");
}

console.log("\n4. on the database");
{
  const { requireLiveDb } = await import("./_require-live-db");
  if (requireLiveDb("the fleet view")) {
    const pg = (await import("pg")).default;
    const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL! });
    const P = `gatefleet-${Date.now()}-`;
    try {
      const now = Date.now(), HOUR = 3_600_000;
      const write = (node: string, at: number, over: Record<string, number> = {}) =>
        h.recordCapacityHour({ busyPct: 0, busyAvgPct: 20, heapPct: 30, rssMb: 4_000, memLimitMb: 16_000, laggingPct: 0, workers: 4, cores: 8, ...over }, P + node, new Date(at));
      await write("a", now - HOUR, { busyPct: 90, busyAvgPct: 95 });   // an older hour, hot
      await write("a", now, { busyPct: 0, busyAvgPct: 25 });           // its newest: calm
      await write("b", now, { busyPct: 85, busyAvgPct: 93 });
      await write("c", now - 30 * 60_000, { busyPct: 70, busyAvgPct: 90 });
      await write("gone", now - 5 * HOUR, { busyPct: 100, busyAvgPct: 99, rssMb: 15_900 });   // silent for five hours
      const fleet = await f.readFleet({ only: P });
      const names = (fleet?.nodes ?? []).map((n) => n.node.slice(P.length));
      ok(fleet !== null && names.length === 3 && !names.includes("gone"), `the fleet is the nodes that reported in the last two hours: a node silent for five has left it  [${names.join(",")}]`);
      const a = fleet!.nodes.find((n) => n.node === P + "a")!;
      ok(a.busyAvgPct === 25 && a.needs.length === 0 && a.workers === 4 && a.cores === 8, "a node is its NEWEST hour, with its workers and cores");
      ok(names[0] !== "a" && fleet!.nodes[0].needs.includes("cpu"), "the nodes that need something are listed first");
      ok(/The fleet needs more nodes/.test(fleet!.advice.headline) && fleet!.advice.needing.cpu.length === 2 && fleet!.advice.moreNodesHelp === true, `two of three short of CPU: "${fleet!.advice.headline}"`);
      ok(/raise CLUSTER_WORKERS/.test(fleet!.nodes[0].advice.find((x) => x.resource === "cpu")!.action), "and each node's own advice still says its own fix (4 workers on 8 cores: raise CLUSTER_WORKERS)");
      ok(fleet!.trends?.cpu.status === "short", "with a day of history the fleet's trend claims nothing");
      const empty = await f.readFleet({ only: `${P}nobody-` });
      ok(empty?.nodes.length === 0 && empty.advice.level === "measuring", "no node reporting is \"not yet measured\"");
    } finally {
      await pool.query(`DELETE FROM capacity_history WHERE node LIKE $1`, [`${P}%`]).catch(() => {});
      await pool.end().catch(() => {});
    }
  }
}

console.log("\n5. where it is said");
{
  const mon = await import("../server/maintenanceMonitor");
  ok(mon.MAINTENANCE_CHECKS.some((c: any) => c.key === "capacity_fleet" && /whole fleet/.test(c.label)), "\"Capacity: the whole fleet\" is a monitored check");
  const src = read("server/maintenanceMonitor.ts");
  const probe = src.slice(src.indexOf('key: "capacity_fleet"'), src.indexOf('key: "capacity_fleet"') + 1500);
  ok(/if \(a\.level === "measuring"\) return \{ status: "not_verified"/.test(probe) && /if \(a\.level === "act"\) return \{ status: "warning"/.test(probe) && /moreNodesHelp: a\.moreNodesHelp/.test(probe) && /status: "unknown", title: "Fleet check failed"/.test(probe),
    "act is a warning with the action and whether more nodes help in its details; unmeasured is not_verified; unreadable is unknown");
  const route = read("server/routes/capacityFleetRoutes.ts");
  ok(/app\.get\("\/api\/maintenance-alerts\/capacity-fleet", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation,/.test(route) && /registerCapacityFleetRoutes\(app\)/.test(read("server/routes.ts")), "an admin route lists the nodes and the fleet's advice");
  ok(!/tenant/i.test(route.slice(route.indexOf("res.json("))), "…naming nodes and their load, and nothing of any tenant's");
  const page = read("client/src/pages/system-health.tsx");
  ok(/fleet && fleet\.nodes\.length > 1/.test(page) && /data-testid="capacity-fleet-nodes"/.test(page) && /queryKey: \["\/api\/maintenance-alerts\/capacity-fleet"\]/.test(page), "System Health shows the nodes as a table when there is more than one");
  ok(/data-testid=\{`capacity-headline-\$\{c\.key\}`\}/.test(page) && /title: states\[c\.key\]\?\.title \?\? "",/.test(read("server/routes.ts")), "…and each check's conclusion (\"The fleet needs more nodes\") is shown as a line of its own, above the figures");
  ok(/ADD COLUMN IF NOT EXISTS workers/.test(read("server/growthHistory.ts")) && /workers = EXCLUDED\.workers, cores = EXCLUDED\.cores/.test(read("server/growthHistory.ts")), "each node records its workers and cores with its hour");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-fleet-says-what-it-needs: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
