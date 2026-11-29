/** ExSIEM — release regression test. */
/**
 * The server says when it needs to grow, and what to grow.
 *
 * An install outgrows its machine without anything failing: detection gets
 * later, searches slower, logs wait longer before they are stored. The numbers
 * that show it existed, but nothing read them out. Taking two installs to 500
 * and 1,000 tenants (2026-11-28) needed a profiler to say "more memory".
 *
 * WHAT IS PINNED
 *   1. An hour of a worker's measurements is summarised as: how often it was
 *      flat out, how full its heap got, how often ingest was behind.
 *   2. The advice, per resource:
 *        - nothing is said before fifteen minutes of measurements — and that
 *          reads "not yet measured", never "fine";
 *        - CPU busy half the hour is "needs more CPU", and the fix named is
 *          the one that applies: more workers when cores are idle, more cores
 *          or another node when every core has a worker;
 *        - memory: the node nearly full → more RAM; one worker near its own
 *          limit with RAM to spare → raise the worker's limit;
 *        - ingest behind a quarter of the hour → it says so, and that nothing
 *          was lost.
 *   3. Every process's facts reach whichever process is asked: the busiest
 *      worker's figure, and resident memory ADDED across processes.
 *   4. The maintenance monitor runs it as three checks, so "grow now" is an
 *      alert like any other: a server with no measurements is not_verified,
 *      a saturated one is a warning whose message says what to do, one with
 *      room is ok.
 *   5. It is started in every worker, and the System Health page shows it.
 *
 * Run: npx tsx --env-file=.env tests/the-server-says-when-it-needs-to-grow.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

process.env.EXSIEM_OFFLINE ??= "true";
const g = await import("../server/growthAdvisor");
const nh = await import("../server/nodeHealth");

console.log("\n1. an hour of measurements");
{
  const quiet = Array.from({ length: 60 }, () => ({ busy: 0.1, heapPct: 30, lagging: false }));
  const w0 = g.summariseGrowthWindow(quiet);
  ok(w0.minutes === 60 && w0.busyPct === 0 && w0.busyAvgPct === 10 && w0.heapPct === 30 && w0.laggingPct === 0, "a quiet hour: never flat out, 10% busy on average, nothing waiting");
  const mixed = [...Array.from({ length: 30 }, () => ({ busy: 0.95, heapPct: 40, lagging: true })), ...Array.from({ length: 30 }, () => ({ busy: 0.2, heapPct: 88, lagging: false }))];
  const w1 = g.summariseGrowthWindow(mixed);
  ok(w1.busyPct === 50 && w1.laggingPct === 50 && w1.heapPct === 88, "half an hour flat out and behind reads as 50% of each; the heap figure is the fullest it got");
  ok(g.summariseGrowthWindow([{ busy: 0.79, heapPct: 1, lagging: false }]).busyPct === 0 && g.summariseGrowthWindow([{ busy: 0.8, heapPct: 1, lagging: false }]).busyPct === 100, "a minute counts as flat out from 80% utilisation, not below");
  ok(g.summariseGrowthWindow([]).minutes === 0, "no samples is no minutes");
}

console.log("\n2. the advice");
{
  const base = { minutes: 60, busyPct: 0, busyAvgPct: 10, heapPct: 30, laggingPct: 0, rssTotalMb: 2_000, memLimitMb: 16_000, workers: 4, cores: 8 };
  const of = (over: Partial<typeof base>, r: string) => g.adviseGrowth({ ...base, ...over }).find((a) => a.resource === r)!;

  const early = g.adviseGrowth({ ...base, minutes: 14, busyPct: 100, heapPct: 99, laggingPct: 100 });
  ok(early.length === 3 && early.every((a) => a.level === "measuring" && /Not yet measured/.test(a.headline) && /14 of the 15 minutes/.test(a.evidence)), "fourteen minutes of measurements, however bad: nothing is concluded, and it says it has not measured yet");
  ok(g.adviseGrowth({ ...base, minutes: 15 }).every((a) => a.level === "fine" && a.action === ""), "fifteen minutes of a quiet server: every resource has room, and there is nothing to do");

  const idleCores = of({ busyPct: 50, busyAvgPct: 85, workers: 2, cores: 8 }, "cpu");
  ok(idleCores.level === "act" && /needs more CPU/.test(idleCores.headline) && /raise CLUSTER_WORKERS/.test(idleCores.action) && /2 workers on 8 cores/.test(idleCores.action), "flat out half the hour with cores unused: needs more CPU — raise CLUSTER_WORKERS");
  ok(/not lost/.test(idleCores.evidence) && /50% of the last 60 minutes/.test(idleCores.evidence), "…and it says what was measured, and that logs are not lost");
  const fullCores = of({ busyPct: 80, workers: 4, cores: 4 }, "cpu");
  ok(fullCores.level === "act" && /more cores/.test(fullCores.action) && !/CLUSTER_WORKERS/.test(fullCores.action), "the same with a worker on every core: more cores or another node — not a setting that would change nothing");
  const capped = of({ busyPct: 80, workers: 8, cores: 32 }, "cpu");
  ok(capped.level === "act" && /another node or pod/.test(capped.action) && !/raise CLUSTER_WORKERS/.test(capped.action), "…and at the eight-worker cap: another node or pod");
  ok(of({ busyPct: 20 }, "cpu").level === "watch" && of({ busyPct: 19 }, "cpu").level === "fine" && of({ busyPct: 49 }, "cpu").level === "watch", "a fifth of the hour flat out is \"getting tight\"; less is fine");

  const nodeFull = of({ rssTotalMb: 14_000, memLimitMb: 16_000, heapPct: 40 }, "memory");
  ok(nodeFull.level === "act" && /needs more memory/.test(nodeFull.headline) && /Add RAM/.test(nodeFull.action) && /13\.7 GB of the 15\.6 GB/.test(nodeFull.evidence), "the processes hold 88% of the server's memory: needs more memory — add RAM");
  const workerFull = of({ rssTotalMb: 4_000, memLimitMb: 64_000, heapPct: 90 }, "memory");
  ok(workerFull.level === "act" && /close to its memory limit/.test(workerFull.headline) && /max-old-space-size/.test(workerFull.action), "one worker at 90% of its own limit on a server with RAM to spare: raise the worker's limit");
  ok(/2 GB per thousand tenants/.test(nodeFull.evidence), "it says why memory grows: every tenant's rules, in every worker");
  ok(of({ heapPct: 70 }, "memory").level === "watch" && of({ rssTotalMb: 11_200 }, "memory").level === "watch" && of({ heapPct: 69, rssTotalMb: 11_000 }, "memory").level === "fine", "70% of either is \"getting tight\"");

  const behind = of({ laggingPct: 25 }, "ingest");
  ok(behind.level === "act" && /faster than this server stores them/.test(behind.headline) && /None were lost/.test(behind.evidence) && /database/.test(behind.action), "logs waiting a quarter of the hour: it says so, that none were lost, and where to look");
  ok(of({ laggingPct: 5 }, "ingest").level === "watch" && of({ laggingPct: 4 }, "ingest").level === "fine", "a twentieth of the hour is worth watching; less is keeping up");
  const all = g.adviseGrowth({ ...base, busyPct: 90, heapPct: 95, laggingPct: 60 });
  ok(all.map((a) => a.resource).join() === "cpu,memory,ingest" && all.every((a) => a.level === "act" && a.action.length > 20), "one piece of advice per resource, each with something to do");
}

console.log("\n3. from every process to the one that is asked");
{
  g._resetGrowthAdvisorForTest();
  for (let i = 0; i < 20; i++) g.sampleGrowthNow({ busy: 0.9, heapPct: 40, lagging: i < 10 });
  const mine = nh.localHealthFacts();
  ok(mine["grow:minutes"] === 20 && mine["grow:busy_pct"] === 100 && mine["grow:lagging_pct"] === 50 && mine["grow:heap_pct"] === 40 && mine[`grow_rss_mb:${process.pid}`] > 0, "a process publishes what its window amounts to as health facts, and its own memory under its pid");
  for (let i = 0; i < 100; i++) g.sampleGrowthNow({ busy: 0.1, heapPct: 10, lagging: false });
  ok(nh.localHealthFacts()["grow:minutes"] === g.GROWTH_WINDOW && (nh.localHealthFacts()["grow:busy_pct"] ?? 0) === 0, "the window is the last hour: older minutes fall out of it");
  // Two other workers' facts, as the cluster module receives and cleans them.
  const other1 = nh.sanitiseHealthFacts({ "grow:minutes": 60, "grow:busy_pct": 70, "grow:busy_avg_pct": 88, "grow:heap_pct": 91, "grow_rss_mb:111": 3000 });
  const other2 = nh.sanitiseHealthFacts({ "grow:minutes": 60, "grow:busy_pct": 5, "grow:heap_pct": 20, "grow_rss_mb:222": 2500, "grow:lagging_pct": 30 });
  ok(Object.keys(other1).length === 5 && Object.keys(other2).length === 5, "the facts pass the cluster module's check on what another process may report");
  const merged = nh.mergeHealthFacts([other1, other2]);
  const advice = g.growthAdviceFrom(merged, { workers: 2, cores: 2, memLimitMb: 6_000 });
  const by = (r: string) => advice.find((a) => a.resource === r)!;
  ok(by("cpu").level === "act" && /70% of the last 60 minutes/.test(by("cpu").evidence), "the CPU advice rests on the BUSIEST worker, not an average that hides it");
  ok(by("memory").level === "act" && /5\.4 GB of the 5\.9 GB/.test(by("memory").evidence), "memory is the workers' ADDED together (3,000 + 2,500 MB of 6,000): 92% — needs more memory");
  ok(by("ingest").level === "act", "and ingest behind is seen whichever worker measured it");
  ok(g.memoryLimitMb() > 256, `this machine's own limit is readable  [${g.memoryLimitMb()} MB]`);
}

console.log("\n4. as maintenance checks");
{
  const mon = await import("../server/maintenanceMonitor");
  const probes: any[] = [...mon.MAINTENANCE_PROBES];
  const keys = ["capacity_cpu", "capacity_memory", "capacity_ingest"];
  ok(keys.every((k) => probes.some((p) => p.key === k)) && keys.every((k) => mon.MAINTENANCE_CHECKS.some((c: any) => c.key === k && /^Capacity: /.test(c.label))), "three capacity checks are among the monitored checks");
  const run = async (k: string) => probes.find((p) => p.key === k).run();
  const clear = () => { for (const k of Object.keys(nh.localHealthFacts())) if (k.startsWith("grow")) nh.setHealthFact(k, 0); };

  clear(); g._resetGrowthAdvisorForTest();
  const fresh = await run("capacity_cpu");
  ok(fresh.status === "not_verified" && !mon.isVerified(fresh.status) && /0 of the 15 minutes/.test(fresh.message), `a server that has just started: "${fresh.status}" — it has not shown it has room, and the tile is not green`);

  for (let i = 0; i < 30; i++) g.sampleGrowthNow({ busy: 0.05, heapPct: 20, lagging: false });
  const calm = await Promise.all(keys.map(run));
  ok(calm.every((r) => r.status === "ok") && /has room/.test(calm[0].title) && /keeping up/.test(calm[2].title), "half an hour of a quiet server: all three ok, each saying what it measured");

  g._resetGrowthAdvisorForTest();
  for (let i = 0; i < 30; i++) g.sampleGrowthNow({ busy: 0.97, heapPct: 93, lagging: true });
  const [cpu, mem, ing] = await Promise.all(keys.map(run));
  ok(cpu.status === "warning" && /needs more CPU/.test(cpu.title) && /What to do: /.test(cpu.message), `half an hour flat out: a warning — "${cpu.title}" — whose message says what to do`);
  ok(mem.status === "warning" && /memory/.test(mem.title) && ing.status === "warning" && /None were lost/.test(ing.message), "…and one each for a worker at 93% of its memory limit and for logs waiting to be stored");
  ok([cpu, mem, ing].every((r) => r.details?.level === "act" && typeof r.details?.action === "string" && r.details.action.length > 20), "the alert's details carry the action, for the integrations that receive it");
  const src = read("server/maintenanceMonitor.ts");
  ok(/if \(advice\.level === "act"\) return \{ status: "warning"/.test(src) && /if \(advice\.level === "measuring"\) return \{ status: "not_verified"/.test(src) && /status: "unknown", title: "Capacity check failed"/.test(src), "act is a warning, not-yet-measured is not_verified, and a probe that cannot measure is unknown — never ok");
  clear(); g._resetGrowthAdvisorForTest();
}

console.log("\n5. started, and shown");
{
  const index = read("server/index.ts");
  ok(/startGrowthAdvisor\(workerId\(\) <= 1 \? \(\) => getCapacityState\(\) !== "healthy" : undefined\);/.test(index), "every worker measures itself; the one that runs the capacity monitor also notes when ingest is behind");
  const cluster = read("server/cluster.ts");
  ok(/export function getNodeHealthFacts\(\): Record<string, number> \{[\s\S]{0,260}return mergeHealthFacts\(\[\.\.\.live\.map\(\(w\) => w\.health\), localHealthFacts\(\)\]\);/.test(cluster) && /growthAdviceFrom\(getNodeHealthFacts\(\),/.test(read("server/maintenanceMonitor.ts")), "the checks read the node's merged facts: every live worker's, and this process's own");
  const page = read("client/src/pages/system-health.tsx");
  ok(/data-testid="card-capacity"/.test(page) && /Does this server need to grow\?/.test(page) && /c\.key\.startsWith\("capacity_"\)/.test(page), "System Health has a \"Does this server need to grow?\" card over the three checks");
  ok(g.GROWTH_SAMPLE_MS === 60_000 && g.GROWTH_WINDOW === 60 && g.GROWTH_MIN_SAMPLES === 15, "one sample a minute, an hour kept, fifteen minutes before anything is said");
}

console.log("\n6. how long the room lasts");
{
  const h = await import("../server/growthHistory");
  const line = (n: number, start: number, perDay: number, from = 20_000) => Array.from({ length: n }, (_, i) => ({ day: from + i, value: start + perDay * i }));
  const six = h.projectTrend(line(6, 1000, 100), 8000);
  ok(six.status === "short" && six.haveDays === 6, "six days of history: no trend is claimed");
  const rising = h.projectTrend(line(10, 1000, 100), 2900);
  ok(rising.status === "rising" && Math.abs(rising.perDay - 100) < 0.001 && rising.daysToLimit === 10, `ten days rising 100 a day from 1,000, now at 1,900, limit 2,900: ten days to go  [${JSON.stringify(rising)}]`);
  const flat = h.projectTrend(line(20, 5000, 1), 8000);
  ok(flat.status === "flat", "a rise of under 2% of the limit a month is not called a trend");
  ok(h.projectTrend(line(20, 5000, -50), 8000).status === "flat", "nor is a fall");
  const spike = h.projectTrend([...line(9, 1000, 100), { day: 20_009, value: 2600 }], 2900);
  ok(spike.status === "rising" && spike.daysToLimit <= 3, "it counts from where the server stands — a high last day is not averaged away");
  const peaks = h.projectTrend([...line(10, 1000, 100), ...line(10, 10, 0)], 2900);
  ok(peaks.status === "rising" && Math.abs(peaks.perDay - 100) < 0.001, "several readings in a day count as that day's PEAK");
  const old = h.projectTrend([...line(40, 9000, -200, 19_900), ...line(8, 1000, 100, 20_000)], 2900);
  ok(old.status === "rising" && old.haveDays <= h.TREND_WINDOW_DAYS, "only the last thirty days are fitted");
  ok(h.projectTrend(line(10, 3000, 100), 2900).status === "rising" && (h.projectTrend(line(10, 3000, 100), 2900) as any).daysToLimit === 0, "already past the limit is zero days, not a negative number");
  const mb = (d: number) => `${Math.round(d)} MB`;
  ok(/needs 7 days of history; this server has 6/.test(h.trendSentence(six, "Memory in use", mb, "the limit")) && /No upward trend over the last 20 days/.test(h.trendSentence(flat, "Memory in use", mb, "the limit")), "the sentence says when there is too little history, and when there is no trend");
  ok(/rising by 100 MB a day over the last 10 days; at this rate it reaches the limit in about 10 days/.test(h.trendSentence(rising, "Memory in use", mb, "the limit")), "…and otherwise the rate and how long, as \"at this rate\"");
  ok(/more than three months away/.test(h.trendSentence(h.projectTrend(line(10, 1000, 100), 50_000), "Memory in use", mb, "the limit")), "a limit more than three months off is said to be that, not given a date");

  // Joined to the advice.
  const days = (n: number, rss0: number, rssPerDay: number, busy0 = 10, busyPerDay = 0) => Array.from({ length: n }, (_, i) => ({ day: 20_000 + i, rssMb: rss0 + rssPerDay * i, memLimitMb: 16_000, busyAvgPct: busy0 + busyPerDay * i, tenants: 100 + i, dbMb: 50_000 + 2_048 * i }));
  const fineMem = g.adviseGrowth({ minutes: 60, busyPct: 0, busyAvgPct: 10, heapPct: 30, laggingPct: 0, rssTotalMb: 8_000, memLimitMb: 16_000, workers: 4, cores: 8 }).find((a) => a.resource === "memory")!;
  const fineCpu = g.adviseGrowth({ minutes: 60, busyPct: 0, busyAvgPct: 10, heapPct: 30, laggingPct: 0, rssTotalMb: 8_000, memLimitMb: 16_000, workers: 4, cores: 8 }).find((a) => a.resource === "cpu")!;
  const soon = g.withTrend(fineMem, h.trendsFromDays(days(10, 8_000, 500)));   // 12,500 now; limit 13,600; 500/day → 3 days
  ok(soon.level === "act" && /needs more memory within about 3 days/.test(soon.headline) && /rising by 500 MB a day/.test(soon.evidence) && /RAM/.test(soon.action), `room now, but two weeks or less of it at this rate: advice to act — "${soon.headline}"`);
  const later = g.withTrend(fineMem, h.trendsFromDays(days(10, 8_000, 100)));  // 8,900 now; 4,700 to go; 47 days
  ok(later.level === "watch" && /in about 7 weeks/.test(later.headline), `seven weeks of room: worth watching, not an alert — "${later.headline}"`);
  const far = g.withTrend(fineMem, h.trendsFromDays(days(10, 2_000, 40)));
  ok(far.level === "fine" && /Memory has room/.test(far.headline) && /more than three months away/.test(far.evidence), "more than three months of room: still \"has room\", with the rate said");
  const steady = g.withTrend(fineMem, h.trendsFromDays(days(10, 8_000, 0)));
  ok(steady.level === "fine" && /No upward trend over the last 10 days/.test(steady.evidence), "no rise: \"has room\", and it says there is no upward trend");
  ok(/needs 7 days of history; this server has 3/.test(g.withTrend(fineMem, h.trendsFromDays(days(3, 8_000, 500))).evidence) && g.withTrend(fineMem, h.trendsFromDays(days(3, 8_000, 500))).level === "fine", "three days of history changes nothing but says a trend needs seven");
  const cpuSoon = g.withTrend(fineCpu, h.trendsFromDays(days(10, 8_000, 0, 30, 4)));   // 66 now; limit 80; 4/day → 4 days
  ok(cpuSoon.level === "act" && /needs more CPU within about 4 days/.test(cpuSoon.headline) && /workers, cores, or another node/.test(cpuSoon.action), "the same for CPU, from the average load");
  const acting = g.adviseGrowth({ minutes: 60, busyPct: 90, busyAvgPct: 95, heapPct: 30, laggingPct: 0, rssTotalMb: 8_000, memLimitMb: 16_000, workers: 4, cores: 8 }).find((a) => a.resource === "cpu")!;
  ok(g.withTrend(acting, h.trendsFromDays(days(10, 8_000, 0))) === acting && g.withTrend(fineMem, null) === fineMem, "advice to act now is left as it is, and no history leaves the advice as it was");
  const hour = g.growthHourFrom({ "grow:minutes": 20, "grow:busy_pct": 10, "grow:busy_avg_pct": 30, "grow:heap_pct": 40, "grow_rss_mb:1": 1000, "grow_rss_mb:2": 500 }, 8_000);
  ok(hour?.rssMb === 1500 && hour.busyAvgPct === 30 && g.growthHourFrom({ "grow:minutes": 14 }, 8_000) === null, "the hourly record takes the node's added memory, and nothing before there are fifteen minutes to stand on");

  // The record itself, on the database.
  const { requireLiveDb } = await import("./_require-live-db");
  if (requireLiveDb("capacity history")) {
    const pg = (await import("pg")).default;
    const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL! });
    const node = `gate-node-${Date.now()}`;
    try {
      ok(await h.ensureCapacityHistoryTable(), "the capacity_history table is created on demand");
      const now = Date.now();
      for (let d = 11; d >= 0; d--) {
        const at = new Date(now - d * 86_400_000);
        await h.recordCapacityHour({ busyPct: 0, busyAvgPct: 20, heapPct: 30, rssMb: 4_000 + (11 - d) * 600, memLimitMb: 16_000, laggingPct: 0 }, node, at);
      }
      // The same hour again, lower then higher: the row keeps the peak.
      await h.recordCapacityHour({ busyPct: 0, busyAvgPct: 5, heapPct: 1, rssMb: 100, memLimitMb: 16_000, laggingPct: 0 }, node, new Date(now));
      await h.recordCapacityHour({ busyPct: 0, busyAvgPct: 20, heapPct: 31, rssMb: 10_700, memLimitMb: 16_000, laggingPct: 0 }, node, new Date(now));
      const rows = (await pool.query(`SELECT count(*)::int AS n, max(rss_mb)::int AS peak, min(tenants)::int AS tenants, min(db_mb)::bigint AS db FROM capacity_history WHERE node = $1`, [node])).rows[0];
      ok(rows.n === 12 && rows.peak === 10_700 && rows.tenants >= 1 && Number(rows.db) > 0, `twelve days, one row an hour per node, keeping the hour's peak — with the tenant count and database size alongside  [${rows.n} rows, peak ${rows.peak}]`);
      h._resetCapacityTrendCacheForTest();
      const t = await h.readCapacityTrends(node);
      ok(t?.memory.status === "rising" && Math.abs((t.memory as any).perDay - 600) < 60 && (t.memory as any).daysToLimit >= 4 && (t.memory as any).daysToLimit <= 6, `read back: memory rising about 600 MB a day, about five days from 85% of 16 GB  [${JSON.stringify(t?.memory)}]`);
      ok(t?.cpu.status === "flat" && t?.latest?.memLimitMb === 16_000, "and a steady average load is flat");
      const other = await h.readCapacityTrends(`${node}-other`);
      ok(other?.memory.status === "short" && other.latest === null, "another node's history is its own: a node with none has no trend");
      const mon = await import("../server/maintenanceMonitor");
      ok(mon.MAINTENANCE_CHECKS.some((c: any) => c.key === "capacity_growth"), "a fourth check reports how fast the install itself is growing");
      const growth = await (mon.MAINTENANCE_PROBES as any[]).find((p) => p.key === "capacity_growth").run();
      ok(growth.status === "ok" || growth.status === "not_verified", `it never alerts: "${growth.status}" — ${String(growth.message).slice(0, 110)}`);
    } finally {
      await pool.query(`DELETE FROM capacity_history WHERE node LIKE $1`, [`${node}%`]).catch(() => {});
      await pool.end().catch(() => {});
    }
  }
  const monSrc = read("server/maintenanceMonitor.ts");
  ok(/const advice = withTrend\(hour, hour\.level === "measuring" \|\| resource === "ingest" \? null : await readCapacityTrends\(\)\);/.test(monSrc), "the capacity checks join the last hour to the trend");
  ok(/if \(workerId\(\) <= 1\) startCapacityHistory\(\(\) => growthHourFrom\(getNodeHealthFacts\(\)\)\);/.test(read("server/index.ts")), "one worker per node writes the node's hour");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-server-says-when-it-needs-to-grow: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
