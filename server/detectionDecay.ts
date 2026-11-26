/**
 * ExSIEM — detection decay: "which detections stopped being able to fire, and
 * when?"
 *
 * detectionCoverage.ts answers, on request, which techniques are COVERED (a
 * rule is enabled and the telemetry it needs is arriving) and which are BLIND
 * (the rule is there, the telemetry is not). That is a photograph. A detection
 * does not usually die when someone looks: a log forwarder is decommissioned,
 * an audit policy is reset by an image rebuild, a cloud connector's token
 * expires — and the rules that depended on it sit enabled and green in the
 * rule list, able to fire on nothing, until the day they were needed.
 *
 * This keeps the previous photograph and compares. When a technique that was
 * COVERED is now BLIND, it raises ONE alert for the tenant naming the
 * techniques, how many rules went with them and which kinds of telemetry
 * stopped arriving. It reports the change once: the next sweep compares
 * against the new state.
 *
 * ── WHAT IT DELIBERATELY DOES NOT REPORT ───────────────────────────────
 *   - A technique that left COVERED because its rule was switched off or
 *     removed (GAP / UNMONITORED). Somebody did that on purpose.
 *   - Anything on the first sweep, or when the coverage report could not be
 *     computed: no "before", or no "now", is not a change.
 *   - A source that is quiet for less than the window. The window is three
 *     days so that a weekend of powered-off workstations is not a decay; the
 *     cost is that a real loss is reported up to three days after it began.
 *
 * It inherits the coverage report's limits: BLIND rests on classifying
 * sources into kinds of telemetry, and a technique can read BLIND because its
 * telemetry was not recognised rather than because it stopped. The alert
 * carries the report's own confidence for that reason.
 */
import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { eq } from "drizzle-orm";
import { db } from "./db";
import { alerts, systemSettings, tenants } from "@shared/schema";
import { createChildLogger } from "./logger";
import { computeDataSourceCoverage, type DataSourceCoverageReport } from "./detectionCoverage";

const log = createChildLogger("detection-decay");

/** Quiet for this long is "stopped arriving". Long enough to span a weekend. */
export const DECAY_WINDOW_DAYS = 3;
/** How often the comparison runs. */
export const DECAY_SWEEP_MS = 24 * 60 * 60 * 1000;
/** This many techniques lost at once, or any catalogued critical/high one, makes the alert high. */
export const MANY_TECHNIQUES = 10;

export interface DecaySnapshot {
  takenAt: string;
  windowDays: number;
  /** Kinds of telemetry arriving. */
  present: string[];
  /** Technique id → what stood behind it. Only COVERED and BLIND are kept: the two states a decay moves between. */
  techniques: Record<string, { name: string; status: "COVERED" | "BLIND"; rules: number; severity: string | null }>;
}

export interface DecayDiff {
  since: string;
  wentBlind: Array<{ id: string; name: string; rules: number; severity: string | null; missing: string[]; confidence: string }>;
  /** Kinds of telemetry that were arriving and are not now. */
  lostTelemetry: string[];
  rulesAffected: number;
}

export function snapshotOf(report: DataSourceCoverageReport): DecaySnapshot {
  const techniques: DecaySnapshot["techniques"] = {};
  for (const t of report.techniques) {
    if (t.status !== "COVERED" && t.status !== "BLIND") continue;
    techniques[t.id] = { name: t.name, status: t.status, rules: t.ruleCount, severity: t.severity ?? null };
  }
  const present = [...new Set(report.techniques.flatMap((t) => t.dataSourcesPresent as string[]))].sort();
  return { takenAt: report.computedAt, windowDays: report.windowDays, present, techniques };
}

/** What was COVERED then and is BLIND now. null when nothing was. */
export function diffDecay(prev: DecaySnapshot | null, report: DataSourceCoverageReport): DecayDiff | null {
  if (!prev) return null;
  const wentBlind: DecayDiff["wentBlind"] = [];
  for (const t of report.techniques) {
    if (t.status !== "BLIND") continue;
    const before = prev.techniques[t.id];
    if (!before || before.status !== "COVERED") continue;
    wentBlind.push({ id: t.id, name: t.name, rules: t.blindRuleCount || t.ruleCount, severity: t.severity ?? null, missing: [...(t.missingDataSources as string[])].sort(), confidence: t.confidence });
  }
  if (wentBlind.length === 0) return null;
  const now = new Set(report.techniques.flatMap((t) => t.dataSourcesPresent as string[]));
  const missingNow = new Set(wentBlind.flatMap((t) => t.missing));
  const lostTelemetry = prev.present.filter((c) => !now.has(c) && missingNow.has(c)).sort();
  wentBlind.sort((a, b) => a.id.localeCompare(b.id));
  return { since: prev.takenAt, wentBlind, lostTelemetry, rulesAffected: wentBlind.reduce((n, t) => n + t.rules, 0) };
}

/** What the alert says. */
export function decayAlert(diff: DecayDiff): { title: string; description: string; severity: "high" | "medium" } {
  const n = diff.wentBlind.length;
  const missing = diff.lostTelemetry.length ? diff.lostTelemetry : [...new Set(diff.wentBlind.flatMap((t) => t.missing))].sort();
  const serious = diff.wentBlind.some((t) => t.severity === "critical" || t.severity === "high");
  const list = diff.wentBlind.slice(0, 12).map((t) => `${t.id} ${t.name}`).join("; ");
  const more = n > 12 ? `; and ${n - 12} more` : "";
  const probable = diff.wentBlind.every((t) => t.confidence !== "confirmed")
    ? " None of these is confirmed: each rests on classifying your sources into kinds of telemetry, so check that the source really stopped before acting."
    : "";
  return {
    title: `[COVERAGE] ${n} detection${n === 1 ? "" : "s"} went blind: ${missing.slice(0, 4).join(", ") || "required"} telemetry stopped arriving`,
    description:
      `${n} ATT&CK technique${n === 1 ? " was" : "s were"} covered at ${diff.since.slice(0, 16).replace("T", " ")} UTC and ${n === 1 ? "is" : "are"} not now: `
      + `the ${diff.rulesAffected} enabled rule${diff.rulesAffected === 1 ? "" : "s"} behind ${n === 1 ? "it" : "them"} need ${missing.join(", ") || "telemetry"} `
      + `and none has arrived in ${DECAY_WINDOW_DAYS} days. The rules are still enabled and will fire on nothing. `
      + `Affected: ${list}${more}.${probable} Find what stopped sending — a forwarder, an audit policy, a connector's credentials — or accept the gap knowingly.`,
    severity: serious || n >= MANY_TECHNIQUES ? "high" : "medium",
  };
}

const keyFor = (tenantId: string) => `detection-decay:${tenantId}`;

export async function loadDecaySnapshot(tenantId: string): Promise<DecaySnapshot | null> {
  const rows = await db.select({ value: systemSettings.value }).from(systemSettings).where(eq(systemSettings.key, keyFor(tenantId))).limit(1);
  const raw = rows[0]?.value;
  if (!raw) return null;
  try {
    const s = JSON.parse(raw) as DecaySnapshot;
    return s && typeof s.takenAt === "string" && s.techniques && typeof s.techniques === "object" && Array.isArray(s.present) ? s : null;
  } catch { return null; }
}

async function storeDecaySnapshot(tenantId: string, snap: DecaySnapshot): Promise<void> {
  const value = JSON.stringify(snap);
  await db.insert(systemSettings).values({ key: keyFor(tenantId), value })
    .onConflictDoUpdate({ target: systemSettings.key, set: { value, updatedAt: new Date() } });
}

export interface DecayWatchResult { status: "first" | "unchanged" | "decayed" | "unavailable"; diff?: DecayDiff; alertId?: string }

/**
 * Compare this tenant's coverage with the last time it was looked at, alert on
 * what went blind, and remember the new state. `compute` is injectable so a
 * test can supply the two photographs.
 */
export async function runDecayWatch(
  tenantId: string,
  compute: (tenantId: string, opts: { windowDays: number }) => Promise<DataSourceCoverageReport> = computeDataSourceCoverage,
): Promise<DecayWatchResult> {
  let report: DataSourceCoverageReport;
  try {
    report = await compute(tenantId, { windowDays: DECAY_WINDOW_DAYS });
  } catch (err: any) {
    // No "now" is not a change. Keep the old photograph so the comparison is
    // made when the report can be computed again.
    log.warn(`coverage could not be computed for ${tenantId}; decay not judged: ${err?.message ?? String(err)}`);
    return { status: "unavailable" };
  }
  const prev = await loadDecaySnapshot(tenantId);
  const diff = diffDecay(prev, report);
  let alertId: string | undefined;
  if (diff) {
    const a = decayAlert(diff);
    const [row] = await db.insert(alerts).values({
      tenantId,
      title: a.title,
      description: a.description,
      severity: a.severity,
      category: "other",
      status: "new",
      iocs: { detectionDecay: true, since: diff.since, lostTelemetry: diff.lostTelemetry, rulesAffected: diff.rulesAffected, techniques: diff.wentBlind.slice(0, 50) },
      threatScore: a.severity === "high" ? 7.0 : 5.0,
    } as any).returning({ id: alerts.id });
    alertId = row?.id;
    log.warn(`${tenantId}: ${a.title}`);
  }
  await storeDecaySnapshot(tenantId, snapshotOf(report));
  return { status: !prev ? "first" : diff ? "decayed" : "unchanged", diff: diff ?? undefined, alertId };
}

let _timer: NodeJS.Timeout | null = null;
let _running = false;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_detection_decay = cycleWatch("detection-decay", { limitMs: LONG_CYCLE_LIMIT_MS });
async function sweepAllTenants(): Promise<void> {
  if (_watch_detection_decay.busy(_running)) return;
  _running = true;
  try {
    const rows = await db.select({ id: tenants.id }).from(tenants).limit(5000);
    for (const t of rows as Array<{ id: string }>) {
      try { await runDecayWatch(t.id); } catch (err: any) { log.warn(`decay watch failed for ${t.id}: ${err?.message ?? String(err)}`); }
      await new Promise((r) => setTimeout(r, 250));   // one tenant's report at a time, with room between
    }
  } catch (err: any) {
    log.warn(`decay sweep failed: ${err?.message ?? String(err)}`);
  } finally { _running = false; }
}

/** Leader-only: compare every tenant's coverage once a day, the first time ten minutes after start. */
export function startDetectionDecayWatch(): void {
  if (_timer) return;
  const first = setTimeout(() => { void sweepAllTenants(); }, 10 * 60_000);
  first.unref?.();
  _timer = setInterval(() => { void sweepAllTenants(); }, DECAY_SWEEP_MS);
  _timer.unref?.();
}

export function stopDetectionDecayWatch(): void {
  if (_timer) { clearInterval(_timer); _timer = null; }
}
