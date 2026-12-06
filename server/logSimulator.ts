/**
 * Log Simulator — the GUI's way to run ./generate_seclogs.
 *
 * Sends synthetic security logs to this server's own syslog listener, over TCP
 * on loopback, so they take the same path as a real device's: the listener,
 * source trust, the parsers, detection, offenses. Nothing is written to the
 * database directly. The events, families and campaigns are the CLI's own
 * (tools/lib/seclog-events.mjs).
 *
 * Two modes:
 *
 *   live      a steady stream now, at 1–100 events a second, for up to seven
 *             days — what `generate_seclogs --7d --eps 20` does.
 *   backfill  a number of events spread over the past 1–7 days, sent as fast
 *             as the rate cap allows, each carrying its own past timestamp in
 *             a syslog header (a syslog receiver takes a bare line's time from
 *             when it arrived). Gives dashboards, searches and reports a week
 *             of history to show in a few minutes.
 *
 * Where the logs land: a loopback sender with no Log Sources row is filed the
 * way the listener files any unmatched trusted sender — into the default
 * tenant (or the first tenant). Only an admin of that tenant (or a superadmin)
 * may start a run, so a tenant admin cannot write into another tenant's data.
 *
 * Indicators: with "seed indicators" on, a pool of known-bad addresses,
 * domains, hashes and URLs is added to that tenant's IOC store (source
 * "log-simulator", tagged "synthetic") and a share of events carries them, so
 * IOC matching fires.
 *
 * One run at a time per server: the generator's RNG, clock and indicator pool
 * are module state.
 */
import net from "node:net";
import { sql } from "drizzle-orm";
import { db } from "./db";
import { storage } from "./storage";
import { createChildLogger } from "./logger";
import { refreshIocCache } from "./realtimePipeline";
import { invalidateIocList } from "./iocListCache";
import { DEFAULT_TENANT_ID } from "@shared/schema";
import {
  setClock, now, seedRng, rnd, ri, pick, chance, IOC_POOL, buildIocPool, backgroundEvent,
  CAMPAIGNS, CAMPAIGN_INFO, FAMILIES, FAMILY_KEYS, ALL_HOSTS, envelope,
} from "../tools/lib/seclog-events.mjs";

const log = createChildLogger("log-simulator");

// ── Limits ────────────────────────────────────────────────────────────────────
// The same ceiling as the CLI: a simulator on the box it is testing must not
// compete with it for CPU. Backfill sends faster, but it is a one-off burst
// and still bounded.
export const LIMITS = {
  liveEpsMax: 100,
  liveDurationMinSec: 10,
  liveDurationMaxSec: 7 * 86400,
  backfillDaysMax: 7,
  backfillEventsMin: 100,
  backfillEventsMax: 200_000,
  backfillCampaignsMax: 500,
  backfillSendEps: 1000,
  iocRateMax: 0.5,
  iocCount: 24,
} as const;

export type SimMode = "live" | "backfill";
export interface SimConfig {
  mode: SimMode;
  families: string[];
  campaigns: string[];
  /** live: events per second */
  eps: number;
  /** live: how long to run */
  durationSec: number;
  /** backfill: how far back the window starts */
  days: number;
  /** backfill: how many background events across the window */
  events: number;
  /** live: per-second chance of starting a campaign; backfill: unused */
  burstRate: number;
  /** backfill: how many campaigns to place across the window */
  campaignCount: number;
  iocs: boolean;
  iocRate: number;
  seed: number | null;
}

export interface SimRun {
  id: string;
  config: SimConfig;
  tenantId: string;
  startedBy: string | null;
  startedAt: string;
  /** live: when it will stop; backfill: null */
  endsAt: string | null;
  /** the span of event times this run covers */
  windowStart: string;
  windowEnd: string;
  state: "starting" | "running" | "finished" | "stopped" | "failed";
  finishedAt: string | null;
  reason: string | null;
  sent: number;
  /** events to send in total (backfill) or expected at the chosen rate (live) */
  target: number;
  /** 0–1: through the window (backfill) or the duration (live) */
  progress: number;
  campaigns: number;
  iocSalted: number;
  iocsSeeded: { created: number; existing: number; failed: number } | null;
  /** rows filed from this run's hosts since it started, as last counted */
  landed: number | null;
  landedAt: string | null;
}

// ── Catalog ───────────────────────────────────────────────────────────────────
export function simulatorCatalog() {
  return {
    families: FAMILIES.map(({ key, label, description, weight }) => ({ key, label, description, weight })),
    campaigns: CAMPAIGNS.map(([key]) => ({ key, ...(CAMPAIGN_INFO[key] ?? { label: key, description: "" }) })),
    limits: LIMITS,
    syslog: { host: "127.0.0.1", port: syslogTcpPort(), transport: "tcp" },
  };
}

function syslogTcpPort(): number {
  const p = parseInt(process.env.SYSLOG_TCP_PORT ?? process.env.SYSLOG_PORT ?? "5514", 10);
  return Number.isFinite(p) && p > 0 ? p : 5514;
}

/** Hosts the generator writes as the syslog hostname — what `landed` counts. */
const SIM_HOSTS = [...new Set([...ALL_HOSTS, "cloudtrail", "exsiem-sim"])];

// ── Validation ────────────────────────────────────────────────────────────────
const num = (v: unknown, d: number) => (v === undefined || v === null || v === "" ? d : Number(v));

/** Normalise and bound a request body; returns the config or the first problem. */
export function parseSimConfig(body: any): { ok: true; config: SimConfig } | { ok: false; error: string } {
  const b = body && typeof body === "object" ? body : {};
  const mode = b.mode === "backfill" ? "backfill" : b.mode === "live" || b.mode === undefined ? "live" : null;
  if (!mode) return { ok: false, error: "mode must be live or backfill" };

  const families: string[] = Array.isArray(b.families) ? b.families.map(String) : [...FAMILY_KEYS];
  const badFam = families.find((f) => !FAMILY_KEYS.includes(f));
  if (badFam) return { ok: false, error: `unknown log family: ${badFam}` };
  if (families.length === 0) return { ok: false, error: "choose at least one log family" };

  const campaignKeys = CAMPAIGNS.map(([k]) => k);
  const campaigns: string[] = Array.isArray(b.campaigns) ? b.campaigns.map(String) : [...campaignKeys];
  const badCamp = campaigns.find((c) => !campaignKeys.includes(c));
  if (badCamp) return { ok: false, error: `unknown campaign: ${badCamp}` };

  const eps = num(b.eps, 20);
  const durationSec = num(b.durationSec, 3600);
  const days = num(b.days, 7);
  const events = Math.round(num(b.events, 20_000));
  const burstRate = num(b.burstRate, 0.02);
  const campaignCount = Math.round(num(b.campaignCount, 40));
  const iocs = b.iocs === true;
  const iocRate = num(b.iocRate, 0.04);
  const seed = b.seed === undefined || b.seed === null || b.seed === "" ? null : Math.trunc(Number(b.seed));

  if (mode === "live") {
    if (!(eps >= 1 && eps <= LIMITS.liveEpsMax)) return { ok: false, error: `eps must be between 1 and ${LIMITS.liveEpsMax}` };
    if (!(durationSec >= LIMITS.liveDurationMinSec && durationSec <= LIMITS.liveDurationMaxSec)) {
      return { ok: false, error: `durationSec must be between ${LIMITS.liveDurationMinSec} and ${LIMITS.liveDurationMaxSec} (7 days)` };
    }
    if (!(burstRate >= 0 && burstRate <= 1)) return { ok: false, error: "burstRate must be between 0 and 1" };
  } else {
    if (!(days > 0 && days <= LIMITS.backfillDaysMax)) return { ok: false, error: `days must be more than 0 and at most ${LIMITS.backfillDaysMax}` };
    if (!(events >= LIMITS.backfillEventsMin && events <= LIMITS.backfillEventsMax)) {
      return { ok: false, error: `events must be between ${LIMITS.backfillEventsMin} and ${LIMITS.backfillEventsMax}` };
    }
    if (!(campaignCount >= 0 && campaignCount <= LIMITS.backfillCampaignsMax)) {
      return { ok: false, error: `campaignCount must be between 0 and ${LIMITS.backfillCampaignsMax}` };
    }
  }
  if (!(iocRate >= 0 && iocRate <= LIMITS.iocRateMax)) return { ok: false, error: `iocRate must be between 0 and ${LIMITS.iocRateMax}` };
  if (seed !== null && !Number.isFinite(seed)) return { ok: false, error: "seed must be a whole number" };

  return { ok: true, config: { mode, families, campaigns, eps, durationSec, days, events, burstRate, campaignCount, iocs, iocRate, seed } };
}

// ── Where the logs land ───────────────────────────────────────────────────────
/** The tenant the syslog listener files an unmatched loopback sender into (see syslogServer.resolveTenantId). */
export async function landingTenantId(): Promise<string> {
  try {
    const tenants = await (storage as any).getTenants?.();
    if (Array.isArray(tenants) && tenants.length > 0) {
      return (tenants.find((t: { id: string }) => t.id === DEFAULT_TENANT_ID) ?? tenants[0]).id;
    }
  } catch { /* fall through */ }
  return DEFAULT_TENANT_ID;
}

// ── Transport ─────────────────────────────────────────────────────────────────
class TcpSender {
  private sock: net.Socket | null = null;
  errors = 0;
  bytes = 0;
  constructor(private host: string, private port: number) {}

  connect(): Promise<void> {
    return new Promise((resolve, reject) => {
      const s = net.createConnection({ host: this.host, port: this.port });
      s.setNoDelay(true);
      const onErr = (e: Error) => { s.destroy(); reject(e); };
      s.once("error", onErr);
      s.setTimeout(5000, () => onErr(new Error("timed out")));
      s.once("connect", () => {
        s.setTimeout(0);
        s.off("error", onErr);
        s.on("error", () => { this.errors++; });
        this.sock = s;
        resolve();
      });
    });
  }

  get open(): boolean { return !!this.sock && !this.sock.destroyed && this.sock.writable; }

  /** Write one line; resolves once the socket can take more (TCP backpressure). */
  async send(line: string): Promise<void> {
    if (!this.open) { this.errors++; throw new Error("the syslog connection closed"); }
    const buf = Buffer.from(line.replace(/[\r\n]+/g, " ") + "\n");
    this.bytes += buf.length;
    if (!this.sock!.write(buf)) {
      await new Promise<void>((r) => this.sock!.once("drain", () => r()));
    }
  }

  async close(): Promise<void> {
    const s = this.sock;
    this.sock = null;
    if (!s) return;
    await new Promise<void>((r) => { s.end(() => r()); setTimeout(r, 2000).unref(); });
    s.destroy();
  }
}

// ── State ─────────────────────────────────────────────────────────────────────
let current: SimRun | null = null;
let last: SimRun | null = null;
let stopRequested = false;
let landedTimer: NodeJS.Timeout | null = null;

export function simulatorStatus(): { running: boolean; run: SimRun | null } {
  const run = current ?? last;
  return { running: !!current, run: run ? { ...run } : null };
}

/** Count rows filed from this run's hosts since it started (index: tenant, source, timestamp). */
async function countLanded(run: SimRun): Promise<void> {
  try {
    const startedAt = new Date(Date.parse(run.startedAt) - 5000);
    const res = await db.execute(sql`
      SELECT COUNT(*)::int AS n FROM security_logs
       WHERE tenant_id = ${run.tenantId}
         AND source IN (${sql.join(SIM_HOSTS.map((h) => sql`${h}`), sql`, `)})
         AND timestamp >= ${new Date(Date.parse(run.windowStart) - 60_000)}
         AND created_at >= ${startedAt}`);
    const rows = ((res as any).rows ?? res) as Array<{ n: number }>;
    run.landed = Number(rows[0]?.n ?? 0);
    run.landedAt = new Date().toISOString();
  } catch (e: any) {
    log.warn(`counting simulated rows failed: ${e?.message ?? e}`);
  }
}

// ── IOC seeding ───────────────────────────────────────────────────────────────
async function seedIndicators(tenantId: string, userId: string | null): Promise<{ created: number; existing: number; failed: number }> {
  const out = { created: 0, existing: 0, failed: 0 };
  const items = [
    ...IOC_POOL.ip.map((v) => ({ type: "IP", value: v })),
    ...IOC_POOL.domain.map((v) => ({ type: "Domain", value: v })),
    ...IOC_POOL.hash.map((v) => ({ type: "Hash", value: v })),
    ...IOC_POOL.url.map((v) => ({ type: "URL", value: v })),
  ];
  for (const it of items) {
    try {
      await storage.createIocEntry({
        ...it,
        tenantId,
        source: "log-simulator",
        confidence: ri(70, 95),
        threatLevel: pick(["medium", "high", "high", "critical"]),
        description: "Synthetic indicator added by the Log Simulator",
        tags: ["synthetic", "log-simulator"],
        createdBy: userId ?? undefined,
      } as any);
      out.created++;
    } catch (e: any) {
      const code = e?.code ?? e?.cause?.code ?? e?.cause?.cause?.code;
      if (code === "23505" || /duplicate key|unique/i.test(String(e?.message ?? ""))) out.existing++;
      else { out.failed++; log.warn(`seeding indicator failed: ${e?.message ?? e}`); }
    }
  }
  await refreshIocCache().catch(() => {});
  invalidateIocList(tenantId);
  return out;
}

// ── Running ───────────────────────────────────────────────────────────────────
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function pickCampaign(keys: string[]): (() => string[]) | null {
  const pool = CAMPAIGNS.filter(([k]) => keys.includes(k));
  return pool.length ? pick(pool)[1] : null;
}

/**
 * Start a run. Resolves once it is under way (connected, indicators seeded);
 * the run itself continues in the background. Refuses while another runs.
 */
export async function startSimulation(config: SimConfig, opts: { tenantId: string; userId: string | null }):
  Promise<{ ok: true; run: SimRun } | { ok: false; status: number; error: string }> {
  if (current) return { ok: false, status: 409, error: "A simulation is already running. Stop it first." };

  const t0 = Date.now();
  const windowStart = config.mode === "backfill" ? new Date(t0 - config.days * 86400_000) : new Date(t0);
  const windowEnd = config.mode === "backfill" ? new Date(t0) : new Date(t0 + config.durationSec * 1000);
  const run: SimRun = {
    id: `sim-${t0.toString(36)}`,
    config,
    tenantId: opts.tenantId,
    startedBy: opts.userId,
    startedAt: new Date(t0).toISOString(),
    endsAt: config.mode === "live" ? windowEnd.toISOString() : null,
    windowStart: windowStart.toISOString(),
    windowEnd: windowEnd.toISOString(),
    state: "starting",
    finishedAt: null,
    reason: null,
    sent: 0,
    target: config.mode === "live" ? Math.round(config.eps * config.durationSec) : config.events,
    progress: 0,
    campaigns: 0,
    iocSalted: 0,
    iocsSeeded: null,
    landed: null,
    landedAt: null,
  };
  current = run;
  stopRequested = false;

  const port = syslogTcpPort();
  const sender = new TcpSender("127.0.0.1", port);
  try {
    await sender.connect();
  } catch (e: any) {
    current = null;
    return { ok: false, status: 503, error: `Could not reach this server's syslog listener at 127.0.0.1:${port} over TCP (${e?.message ?? e}). Is the listener running on this node?` };
  }

  seedRng(config.seed);
  setClock(null);
  buildIocPool(LIMITS.iocCount);
  if (config.iocs) {
    try { run.iocsSeeded = await seedIndicators(opts.tenantId, opts.userId); }
    catch (e: any) { log.warn(`indicator seeding failed: ${e?.message ?? e}`); run.iocsSeeded = { created: 0, existing: 0, failed: LIMITS.iocCount }; }
  }

  run.state = "running";
  log.info("Log simulation started", { id: run.id, mode: config.mode, tenantId: opts.tenantId, target: run.target });
  landedTimer = setInterval(() => { void countLanded(run); }, 10_000);
  landedTimer.unref();

  const body = config.mode === "live" ? runLive(run, sender) : runBackfill(run, sender);
  void body
    .then((reason) => finish(run, sender, stopRequested ? "stopped" : "finished", reason))
    .catch((e) => finish(run, sender, "failed", e?.message ?? String(e)));
  return { ok: true, run: { ...run } };
}

export function stopSimulation(): boolean {
  if (!current) return false;
  stopRequested = true;
  return true;
}

async function finish(run: SimRun, sender: TcpSender, state: SimRun["state"], reason: string): Promise<void> {
  await sender.close().catch(() => {});
  setClock(null);
  if (landedTimer) { clearInterval(landedTimer); landedTimer = null; }
  run.state = state;
  run.reason = reason;
  run.finishedAt = new Date().toISOString();
  current = null;
  last = run;
  log.info("Log simulation ended", { id: run.id, state, reason, sent: run.sent, campaigns: run.campaigns });
  // Batches are written a few seconds after they arrive; count once they have.
  setTimeout(() => { void countLanded(run); }, 8000).unref();
  void countLanded(run);
}

function salted(run: SimRun): boolean {
  const s = run.config.iocRate > 0 && chance(run.config.iocRate);
  if (s) run.iocSalted++;
  return s;
}

/** A steady stream at the chosen rate, paced in 100 ms slices like the CLI. */
async function runLive(run: SimRun, sender: TcpSender): Promise<string> {
  const cfg = run.config;
  const endAt = Date.parse(run.windowEnd);
  const TICK = 100;
  let credit = 0;
  const pending: string[] = [];
  while (!stopRequested) {
    const tickStart = Date.now();
    if (tickStart >= endAt) { run.progress = 1; return "the chosen duration elapsed"; }
    run.progress = Math.min(1, (tickStart - Date.parse(run.startedAt)) / (cfg.durationSec * 1000));
    credit += (cfg.eps * TICK) / 1000;
    let n = Math.floor(credit);
    credit -= n;
    if (cfg.burstRate > 0 && pending.length < 5000 && chance(cfg.burstRate * (TICK / 1000))) {
      const fn = pickCampaign(cfg.campaigns);
      if (fn) { pending.push(...fn()); run.campaigns++; }
    }
    while (n-- > 0) {
      const line = pending.length ? pending.shift()! : backgroundEvent(salted(run), cfg.families);
      await sender.send(envelope(line, now()));
      run.sent++;
    }
    const spent = Date.now() - tickStart;
    if (spent < TICK) await sleep(TICK - spent);
  }
  return "stopped from the Log Simulator page";
}

/**
 * Walk the clock from the start of the window to now, one background event
 * per step, dropping each campaign in at its own moment with its lines a few
 * seconds apart (so a threshold rule sees them inside its window).
 */
async function runBackfill(run: SimRun, sender: TcpSender): Promise<string> {
  const cfg = run.config;
  const start = Date.parse(run.windowStart);
  const span = Date.parse(run.windowEnd) - start;
  const step = span / cfg.events;
  const campaignAt = cfg.campaigns.length
    ? Array.from({ length: cfg.campaignCount }, () => start + Math.floor(rnd() * span)).sort((a, b) => a - b)
    : [];
  let ci = 0;
  let sentThisSecond = 0;
  let secondStarted = Date.now();
  const pace = async () => {
    if (++sentThisSecond < LIMITS.backfillSendEps) return;
    const wait = 1000 - (Date.now() - secondStarted);
    if (wait > 0) await sleep(wait);
    sentThisSecond = 0;
    secondStarted = Date.now();
  };

  try {
    for (let i = 0; i < cfg.events && !stopRequested; i++) {
      const t = start + i * step + Math.floor(rnd() * step);
      run.progress = i / cfg.events;
      while (ci < campaignAt.length && campaignAt[ci] <= t && !stopRequested) {
        const fn = pickCampaign(cfg.campaigns);
        let ct = campaignAt[ci++];
        if (!fn) continue;
        setClock(() => new Date(ct));
        const lines = fn();
        run.campaigns++;
        for (const line of lines) {
          ct += ri(1, 4) * 1000;
          await sender.send(envelope(line, new Date(ct)));
          run.sent++;
          await pace();
        }
      }
      const at = new Date(t);
      setClock(() => at);
      await sender.send(envelope(backgroundEvent(salted(run), cfg.families), at));
      run.sent++;
      await pace();
    }
  } finally {
    setClock(null);
  }
  if (!stopRequested) run.progress = 1;
  return stopRequested ? "stopped from the Log Simulator page" : `sent ${run.sent.toLocaleString("en-US")} events across the window`;
}

/** For tests: forget the last run. */
export function _resetSimulatorForTest(): void {
  if (current) throw new Error("a simulation is running");
  last = null;
}
