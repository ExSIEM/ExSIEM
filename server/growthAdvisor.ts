/**
 * Does this server need to grow? — said by the server, with what to grow.
 *
 * An install outgrows its machine gradually. Nothing fails: detection gets a
 * little later, searches a little slower, logs wait a little longer in the
 * journal before they are stored. The numbers that show it were all there
 * (a worker's event loop, its heap, the capacity monitor's state), but an
 * operator had to know to look, know which number meant what, and know what
 * to change. Two installs taken to 500 and 1,000 tenants on purpose
 * (2026-11-28) needed a profiler to say "this one needs more memory".
 *
 * So each process keeps an hour of its own measurements, a minute apart:
 *
 *   busy     how much of each minute its event loop was working (utilisation)
 *   heap     how much of its memory limit its heap held
 *   lagging  whether the ingest pipeline was behind (capacityMonitor's state
 *            was not "healthy") — nothing lost; logs waiting to be stored
 *
 * and publishes what the hour amounts to as health facts (server/nodeHealth.ts),
 * which reach whichever process is asked. `adviseGrowth` turns the node's
 * facts into at most one piece of advice per resource — CPU, memory, ingest —
 * each with the measurement it rests on and the setting or hardware to change.
 * The maintenance monitor runs it as three checks (server/maintenanceMonitor.ts),
 * so advice to act arrives the way every other operator alert does: on System
 * Health, through the tenant's notification integrations, and by email.
 *
 * WHAT IT WILL NOT DO. It does not predict ("in 40 days…") — an hour of
 * measurements cannot. It does not speak before it has fifteen minutes of
 * them: until then the checks read "not yet measured", not "fine". And it
 * describes THIS node: with several pods, each says what it sees.
 *
 * `adviseGrowth` is a pure function of its input, tested without a clock.
 *
 * #StumpIndustriesLLC;)
 */
import os from "os";
import { readFileSync } from "fs";
import { getHeapStatistics } from "v8";
import { performance } from "perf_hooks";
import { setHealthFact } from "./nodeHealth";
import { trendSentence, TREND_ALERT_DAYS, TREND_MENTION_DAYS, type CapacityTrends } from "./growthHistory";

/** One sample a minute, an hour kept. */
export const GROWTH_SAMPLE_MS = 60_000;
export const GROWTH_WINDOW = 60;
/** Fewer samples than this and nothing is said either way. */
export const GROWTH_MIN_SAMPLES = 15;
/** A minute counts as "busy" when the event loop worked for this share of it. */
export const BUSY_AT = 0.8;

export interface GrowthSample { busy: number; heapPct: number; lagging: boolean }

/** What an hour of samples amounts to. */
export function summariseGrowthWindow(samples: ReadonlyArray<GrowthSample>): { minutes: number; busyPct: number; busyAvgPct: number; heapPct: number; laggingPct: number } {
  const n = samples.length;
  if (n === 0) return { minutes: 0, busyPct: 0, busyAvgPct: 0, heapPct: 0, laggingPct: 0 };
  const pct = (k: number) => Math.round((k / n) * 100);
  return {
    minutes: n,
    busyPct: pct(samples.filter((s) => s.busy >= BUSY_AT).length),
    busyAvgPct: Math.round((samples.reduce((a, s) => a + s.busy, 0) / n) * 100),
    heapPct: Math.round(Math.max(...samples.map((s) => s.heapPct))),
    laggingPct: pct(samples.filter((s) => s.lagging).length),
  };
}

export interface GrowthInput {
  /** Minutes of measurements behind the numbers (the longest any process has). */
  minutes: number;
  /** Share of the last hour's minutes in which the busiest worker was busy. */
  busyPct: number;
  /** That worker's average utilisation over the hour. */
  busyAvgPct: number;
  /** The fullest any worker's heap got, as a share of its limit. */
  heapPct: number;
  /** Share of the last hour's minutes the ingest pipeline was behind. */
  laggingPct: number;
  /** Resident memory of every ExSIEM process on this node, and what the node may use. */
  rssTotalMb: number;
  memLimitMb: number;
  workers: number;
  cores: number;
}

export type GrowthResource = "cpu" | "memory" | "ingest";
export interface GrowthAdvice {
  resource: GrowthResource;
  /** act: grow now. watch: heading there. fine: measured, with room. measuring: not enough yet to say. */
  level: "act" | "watch" | "fine" | "measuring";
  headline: string;
  /** The measurement, in a sentence. */
  evidence: string;
  /** What to change. Empty when there is nothing to do. */
  action: string;
}

/** The most workers a node runs however many cores it has (CLUSTER_WORKERS=auto's cap). */
const WORKER_CAP = 8;
const gb = (mb: number) => (mb / 1024).toFixed(1);

/** One piece of advice per resource, from the node's last hour. */
export function adviseGrowth(i: GrowthInput): GrowthAdvice[] {
  if (i.minutes < GROWTH_MIN_SAMPLES) {
    const wait = `${i.minutes} of the ${GROWTH_MIN_SAMPLES} minutes of measurements needed`;
    return (["cpu", "memory", "ingest"] as const).map((resource) => ({
      resource, level: "measuring" as const,
      headline: "Not yet measured", evidence: `This server has ${wait} before it can say whether it needs to grow.`, action: "",
    }));
  }
  const out: GrowthAdvice[] = [];

  // ── CPU ────────────────────────────────────────────────────────────────
  {
    const evidence = `Its busiest worker was working flat out (over ${Math.round(BUSY_AT * 100)}% of the time) for ${i.busyPct}% of the last ${i.minutes} minutes, and ${i.busyAvgPct}% busy on average.`;
    const room = i.workers < Math.min(i.cores, WORKER_CAP);
    const action = room
      ? `It runs ${i.workers} worker${i.workers === 1 ? "" : "s"} on ${i.cores} cores: raise CLUSTER_WORKERS (or set it to auto) so the other cores are used.`
      : i.workers >= WORKER_CAP
        ? `It already runs the most workers one node uses (${WORKER_CAP}): add another node or pod behind the same database.`
        : `Every one of its ${i.cores} core${i.cores === 1 ? "" : "s"} already has a worker: give it more cores, or add another node or pod behind the same database.`;
    if (i.busyPct >= 50) out.push({ resource: "cpu", level: "act", headline: "This server needs more CPU", evidence: `${evidence} Detection and searches slow down first; logs are not lost — they wait in the journal until there is time to store them.`, action });
    else if (i.busyPct >= 20) out.push({ resource: "cpu", level: "watch", headline: "CPU is getting tight", evidence, action });
    else out.push({ resource: "cpu", level: "fine", headline: "CPU has room", evidence, action: "" });
  }

  // ── Memory ─────────────────────────────────────────────────────────────
  {
    const nodePct = i.memLimitMb > 0 ? Math.round((i.rssTotalMb / i.memLimitMb) * 100) : 0;
    const evidence = `Its fullest worker used ${i.heapPct}% of the memory a worker is allowed, and ExSIEM's processes together hold ${gb(i.rssTotalMb)} GB of the ${gb(i.memLimitMb)} GB this server may use (${nodePct}%).`;
    const why = " Each worker keeps every tenant's detection rules in memory — about 2 GB per thousand tenants — so this grows as tenants are added.";
    if (nodePct >= 85) out.push({ resource: "memory", level: "act", headline: "This server needs more memory", evidence: evidence + why, action: "Add RAM (or raise the container's memory limit). Fewer workers would also fit, at the cost of CPU." });
    else if (i.heapPct >= 85) out.push({ resource: "memory", level: "act", headline: "A worker is close to its memory limit", evidence: evidence + why, action: "Raise the worker's limit — NODE_OPTIONS=--max-old-space-size=<MB> in the service's environment — if the server has the RAM for it; add RAM if it does not." });
    else if (nodePct >= 70 || i.heapPct >= 70) out.push({ resource: "memory", level: "watch", headline: "Memory is getting tight", evidence: evidence + why, action: "Plan for more RAM before adding many more tenants." });
    else out.push({ resource: "memory", level: "fine", headline: "Memory has room", evidence, action: "" });
  }

  // ── Ingest ─────────────────────────────────────────────────────────────
  {
    const evidence = `Logs were waiting to be stored for ${i.laggingPct}% of the last ${i.minutes} minutes. None were lost: they are kept in the queue and on disk until they are written.`;
    const action = "The database or the workers cannot keep up with what is arriving. If the CPU check also says to grow, start there; otherwise it is the database — more connections, faster storage, or a larger database server.";
    if (i.laggingPct >= 25) out.push({ resource: "ingest", level: "act", headline: "Logs are arriving faster than this server stores them", evidence, action });
    else if (i.laggingPct >= 5) out.push({ resource: "ingest", level: "watch", headline: "Ingest fell behind at times", evidence, action });
    else out.push({ resource: "ingest", level: "fine", headline: "Ingest is keeping up", evidence, action: "" });
  }
  return out;
}

// ── This process's measurements ──────────────────────────────────────────────

const samples: GrowthSample[] = [];
let timer: ReturnType<typeof setInterval> | null = null;
let lastElu = performance.eventLoopUtilization();
let laggingNow: () => boolean = () => false;

/** Take one sample and publish what the window amounts to. Exported for the gate; the timer calls it. */
export function sampleGrowthNow(now?: Partial<GrowthSample>): void {
  const elu = performance.eventLoopUtilization();
  const busy = performance.eventLoopUtilization(elu, lastElu).utilization;
  lastElu = elu;
  const heap = getHeapStatistics();
  const sample: GrowthSample = {
    busy: now?.busy ?? (Number.isFinite(busy) ? busy : 0),
    heapPct: now?.heapPct ?? (heap.heap_size_limit > 0 ? (heap.used_heap_size / heap.heap_size_limit) * 100 : 0),
    lagging: now?.lagging ?? (() => { try { return laggingNow(); } catch { return false; } })(),
  };
  samples.push(sample);
  if (samples.length > GROWTH_WINDOW) samples.splice(0, samples.length - GROWTH_WINDOW);
  const w = summariseGrowthWindow(samples);
  // Facts merge across the node's processes by taking the largest, which is
  // what each of these should be: the longest watch, the busiest worker, the
  // fullest heap. Resident memory is ADDED across processes, so each files its
  // own under its pid.
  setHealthFact("grow:minutes", w.minutes);
  setHealthFact("grow:busy_pct", w.busyPct);
  setHealthFact("grow:busy_avg_pct", w.busyAvgPct);
  setHealthFact("grow:heap_pct", w.heapPct);
  setHealthFact("grow:lagging_pct", w.laggingPct);
  setHealthFact(`grow_rss_mb:${process.pid}`, Math.round(process.memoryUsage().rss / 1048576));
}

/** Start measuring this process. `isLagging` is asked each minute where the ingest pipeline runs. */
export function startGrowthAdvisor(isLagging?: () => boolean): void {
  if (isLagging) laggingNow = isLagging;
  if (timer) return;
  lastElu = performance.eventLoopUtilization();
  timer = setInterval(() => sampleGrowthNow(), GROWTH_SAMPLE_MS);
  timer.unref?.();
}

export function stopGrowthAdvisor(): void { if (timer) { clearInterval(timer); timer = null; } }
export function _resetGrowthAdvisorForTest(): void { samples.length = 0; lastElu = performance.eventLoopUtilization(); }

/** What this node may use: the container's memory limit when it has one, the machine's memory otherwise. */
export function memoryLimitMb(): number {
  const machine = os.totalmem() / 1048576;
  for (const f of ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"]) {
    try {
      const raw = readFileSync(f, "utf8").trim();
      const n = Number(raw);
      if (raw !== "max" && Number.isFinite(n) && n > 0 && n / 1048576 < machine) return Math.round(n / 1048576);
    } catch { /* not in a container, or not this cgroup version */ }
  }
  return Math.round(machine);
}

/** This node's figures for the hourly record (server/growthHistory.ts) — null until there are enough minutes to stand on. */
export function growthHourFrom(facts: Record<string, number>, memLimitMb = memoryLimitMb()): { busyPct: number; busyAvgPct: number; heapPct: number; rssMb: number; memLimitMb: number; laggingPct: number; workers: number; cores: number } | null {
  if ((facts["grow:minutes"] ?? 0) < GROWTH_MIN_SAMPLES) return null;
  let rss = 0, workers = 0;
  // Every measuring process files its memory under its pid: adding them is the node's memory, counting them its workers.
  for (const [k, v] of Object.entries(facts)) if (k.startsWith("grow_rss_mb:")) { rss += v; workers++; }
  return { workers, cores: typeof os.availableParallelism === "function" ? os.availableParallelism() : os.cpus().length,
    busyPct: facts["grow:busy_pct"] ?? 0, busyAvgPct: facts["grow:busy_avg_pct"] ?? 0, heapPct: facts["grow:heap_pct"] ?? 0, rssMb: rss, memLimitMb, laggingPct: facts["grow:lagging_pct"] ?? 0 };
}

/**
 * The same advice with what the weeks behind it show (server/growthHistory.ts).
 *
 * Advice to act now is left as it is — a trend adds nothing to "grow now".
 * Where the last hour had room, the trend says how long the room lasts: a
 * projection inside two weeks becomes advice to act ("…within about 9 days"),
 * one inside ninety days makes it worth watching, and otherwise the sentence
 * is added so "has room" is not read as "will always have".
 */
export function withTrend(advice: GrowthAdvice, trends: CapacityTrends | null): GrowthAdvice {
  if (!trends || advice.level === "act" || advice.level === "measuring" || advice.resource === "ingest") return advice;
  const t = advice.resource === "memory" ? trends.memory : trends.cpu;
  const sentence = advice.resource === "memory"
    ? trendSentence(t, "Memory in use", (d) => (d >= 1024 ? `${(d / 1024).toFixed(1)} GB` : `${Math.round(d)} MB`), "the point where this server needs more")
    : trendSentence(t, "Its average load", (d) => `${d.toFixed(1)} points`, "the point where it needs more CPU");
  const evidence = `${advice.evidence} ${sentence}`;
  if (t.status !== "rising" || t.daysToLimit > TREND_MENTION_DAYS) return { ...advice, evidence };
  const soon = t.daysToLimit <= TREND_ALERT_DAYS;
  const noun = advice.resource === "memory" ? "memory" : "CPU";
  const when = t.daysToLimit <= 0 ? "now" : t.daysToLimit < 21 ? `within about ${t.daysToLimit} day${t.daysToLimit === 1 ? "" : "s"}` : `in about ${Math.round(t.daysToLimit / 7)} weeks`;
  const action = advice.action || (advice.resource === "memory" ? "Plan for more RAM (or a higher container memory limit) before then." : "Plan for more workers, cores, or another node before then.");
  return { ...advice, level: soon ? "act" : "watch", headline: `At this rate this server needs more ${noun} ${when}`, evidence, action };
}

/** The advice for this node, from the facts every process on it published. */
export function growthAdviceFrom(facts: Record<string, number>, node: { workers: number; cores?: number; memLimitMb?: number }): GrowthAdvice[] {
  let rss = 0;
  for (const [k, v] of Object.entries(facts)) if (k.startsWith("grow_rss_mb:")) rss += v;
  return adviseGrowth({
    minutes: facts["grow:minutes"] ?? 0,
    busyPct: facts["grow:busy_pct"] ?? 0,
    busyAvgPct: facts["grow:busy_avg_pct"] ?? 0,
    heapPct: facts["grow:heap_pct"] ?? 0,
    laggingPct: facts["grow:lagging_pct"] ?? 0,
    rssTotalMb: rss,
    memLimitMb: node.memLimitMb ?? memoryLimitMb(),
    workers: Math.max(1, node.workers),
    cores: node.cores ?? (typeof os.availableParallelism === "function" ? os.availableParallelism() : os.cpus().length),
  });
}
