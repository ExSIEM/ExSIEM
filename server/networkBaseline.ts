import { db } from './db';
import { sql } from 'drizzle-orm';
import { createChildLogger } from './logger';

const log = createChildLogger('network-baseline');

/**
 * Select an IP's "typical active hours" from per-(day,hour) activity rows.
 *
 * An hour counts as typical only if it recurs on a meaningful fraction of the
 * observed days (≥20%, floor 2). The old logic marked an hour typical if it was
 * seen on ANY single day, so one late-night maintenance event permanently added
 * that hour and any 24/7 host ended up with all 24 hours — leaving the off_hours
 * detector unable to ever fire. Pure + exported so it's unit-testable.
 */
export function selectTypicalActiveHours(dayHourRows: { day: string; hour: number }[]): number[] {
  const daysByHour = new Map<number, Set<string>>();
  const distinctDays = new Set<string>();
  for (const row of dayHourRows) {
    const day = String(row.day).slice(0, 10);
    const hr = Number(row.hour);
    if (!Number.isFinite(hr)) continue;
    distinctDays.add(day);
    let daySet = daysByHour.get(hr);
    if (!daySet) { daySet = new Set<string>(); daysByHour.set(hr, daySet); }
    daySet.add(day);
  }
  const minDaysForTypical = Math.max(2, Math.ceil(distinctDays.size * 0.2));
  return [...daysByHour.entries()]
    .filter(([, days]) => days.size >= minDaysForTypical)
    .map(([h]) => h)
    .sort((a, b) => a - b);
}

// ── Robust statistics ─────────────────────────────────────────────────────────
// The volume detector used mean + stdDev, which a gradual "boiling-frog" attacker
// defeats: emitting a slowly-rising volume drags the mean (and stdDev) upward, so
// `mean + 3·stdDev` climbs and a later exfil/beacon spike stays under threshold.
// Median + MAD (median absolute deviation) barely move under a slow ramp — the
// attacker would have to inflate the MAJORITY of days to shift the median, which
// is far more visible and is separately caught by the drift detector below.

/** Median of a numeric array (0 for empty). Pure + exported for unit testing. */
export function median(nums: number[]): number {
  if (!nums.length) return 0;
  const s = [...nums].sort((a, b) => a - b);
  const mid = s.length >> 1;
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

/**
 * Median Absolute Deviation, scaled by 1.4826 so it is a consistent estimator of
 * the standard deviation for normally-distributed data (drop-in for stdDev in a
 * `median + k·spread` threshold). Pure + exported.
 */
export function scaledMAD(nums: number[], med?: number): number {
  if (!nums.length) return 0;
  const m = med ?? median(nums);
  const absDev = nums.map((v) => Math.abs(v - m));
  return median(absDev) * 1.4826;
}

/**
 * Split day-ordered daily counts into an older reference window and a recent
 * window and compare their medians. A sustained ramp (baseline poisoning) shows
 * up as recentMedian materially above olderMedian even when no single hour spikes
 * — the "boiling frog" made visible. driftRatio = recent/older (Infinity if the
 * IP was silent in the older window and active now). Pure + exported.
 */
export function computeBaselineDrift(dailyCountsInDayOrder: number[]): {
  olderMedian: number; recentMedian: number; driftRatio: number;
} {
  const n = dailyCountsInDayOrder.length;
  if (n < 4) return { olderMedian: 0, recentMedian: 0, driftRatio: 1 };
  const split = Math.floor(n * 0.6); // first 60% = older reference, last 40% = recent
  const olderMedian = median(dailyCountsInDayOrder.slice(0, split));
  const recentMedian = median(dailyCountsInDayOrder.slice(split));
  const driftRatio = olderMedian > 0 ? recentMedian / olderMedian : (recentMedian > 0 ? Infinity : 1);
  return { olderMedian, recentMedian, driftRatio };
}

/**
 * Volume-weighted typical-hours selection. Like selectTypicalActiveHours (an hour
 * must recur on ≥20% of days) but ADDITIONALLY requires the hour to carry a
 * meaningful share of the entity's total events. The presence-only rule let an
 * attacker mark every hour "typical" by emitting a single low-volume event per
 * hour across a handful of days — permanently disabling the off_hours detector.
 * Requiring ≥1% of total volume (and ≥ the per-hour-even share is not required)
 * means a negligible beacon can't establish an hour as typical for a real host.
 * Pure + exported.
 */
export function selectTypicalActiveHoursWeighted(
  rows: { day: string; hour: number; events: number }[],
): number[] {
  const daysByHour = new Map<number, Set<string>>();
  const eventsByHour = new Map<number, number>();
  const distinctDays = new Set<string>();
  let totalEvents = 0;
  for (const row of rows) {
    const day = String(row.day).slice(0, 10);
    const hr = Number(row.hour);
    const ev = Number(row.events) || 0;
    if (!Number.isFinite(hr)) continue;
    distinctDays.add(day);
    let daySet = daysByHour.get(hr);
    if (!daySet) { daySet = new Set<string>(); daysByHour.set(hr, daySet); }
    daySet.add(day);
    eventsByHour.set(hr, (eventsByHour.get(hr) || 0) + ev);
    totalEvents += ev;
  }
  const minDaysForTypical = Math.max(2, Math.ceil(distinctDays.size * 0.2));
  // An hour must carry at least 1% of total volume to count — a single-event-per
  // hour poisoning beacon falls far below this for any host with real traffic.
  const minEventsForTypical = Math.max(1, totalEvents * 0.01);
  return [...daysByHour.entries()]
    .filter(([hr, days]) => days.size >= minDaysForTypical && (eventsByHour.get(hr) || 0) >= minEventsForTypical)
    .map(([h]) => h)
    .sort((a, b) => a - b);
}

export interface NetworkBaseline {
  entityId: string;  // IP address or subnet CIDR
  entityType: 'ip' | 'subnet';
  tenantId: string;
  avgDailyEvents: number;
  stdDevDailyEvents: number;
  // Robust (outlier/poisoning-resistant) volume statistics — preferred by the
  // volume-spike detector; avg/stdDev retained for back-compat / display.
  medianDailyEvents: number;
  madDailyEvents: number;   // scaled MAD (≈ stdDev estimator)
  // Baseline-drift indicators (recent vs older window within the 30d baseline).
  olderMedianDailyEvents: number;
  recentMedianDailyEvents: number;
  topDestinationPorts: number[];
  topProtocols: string[];
  typicalActiveHours: number[];  // hours of day (0-23) typically active
  topCategories: string[];
  firstSeen: string;
  lastUpdated: string;
  sampleDays: number;
}

export interface NetworkAnomaly {
  entityId: string;
  anomalyType: 'volume_spike' | 'new_port' | 'off_hours' | 'new_destination' | 'protocol_change' | 'baseline_drift';
  severity: 'low' | 'medium' | 'high' | 'critical';
  description: string;
  observedValue: number | string;
  expectedValue: number | string;
  timestamp: string;
}

// Compute baseline for a specific IP from the last 30 days of logs
export async function computeIpBaseline(ip: string, tenantId: string): Promise<NetworkBaseline | null> {
  try {
    const since30d = new Date(Date.now() - 30 * 86_400_000);

    // Daily event counts
    const dailyStats = await db.execute(sql`
      SELECT
        DATE(timestamp) as day,
        COUNT(*) as events,
        ARRAY_AGG(DISTINCT category) as categories,
        EXTRACT(HOUR FROM timestamp) as hour
      FROM security_logs
      WHERE tenant_id = ${tenantId}
        AND source_ip = ${ip}
        AND timestamp >= ${since30d}
      GROUP BY DATE(timestamp), EXTRACT(HOUR FROM timestamp)
    `).then((r: any) => r.rows ?? r).catch(() => []);

    if (!dailyStats || dailyStats.length === 0) return null;

    // Group by day for avg/stddev
    const byDay = new Map<string, number>();
    const categories = new Set<string>();

    for (const row of dailyStats as any[]) {
      const day = String(row.day).slice(0, 10);
      byDay.set(day, (byDay.get(day) || 0) + Number(row.events || 0));
      if (Array.isArray(row.categories)) {
        for (const c of row.categories) if (c) categories.add(c);
      }
    }

    // Typical hours are frequency-weighted (recurring on ≥20% of days) AND
    // volume-weighted (the hour must carry ≥1% of total events) — so neither a
    // stray 03:00 event nor a low-volume per-hour poisoning beacon can mark an
    // hour typical, and 24/7 hosts don't swallow all 24 hours. See helper.
    const typicalActiveHours = selectTypicalActiveHoursWeighted(
      (dailyStats as any[]).map((row) => ({ day: String(row.day), hour: Number(row.hour), events: Number(row.events) || 0 })),
    );

    const dailyCounts = [...byDay.values()];
    const n = Math.max(dailyCounts.length, 1);
    const avg = dailyCounts.reduce((a, b) => a + b, 0) / n;
    // `(d * d)` instead of `Math.pow(d, 2)` — same result, ~2× faster
    // inside the reduce, no function-call overhead per element.
    const variance = dailyCounts.reduce((acc, v) => { const d = v - avg; return acc + d * d; }, 0) / n;
    const stdDev = Math.sqrt(variance);

    // Robust volume stats (poisoning-resistant) + drift over the window. Day order
    // is chronological because 'YYYY-MM-DD' keys sort lexically = by date.
    const med = median(dailyCounts);
    const mad = scaledMAD(dailyCounts, med);
    const countsInDayOrder = [...byDay.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, v]) => v);
    const drift = computeBaselineDrift(countsInDayOrder);

    return {
      entityId: ip,
      entityType: 'ip',
      tenantId,
      avgDailyEvents: Math.round(avg),
      stdDevDailyEvents: Math.round(stdDev),
      medianDailyEvents: Math.round(med),
      madDailyEvents: Math.round(mad),
      olderMedianDailyEvents: Math.round(drift.olderMedian),
      recentMedianDailyEvents: Math.round(drift.recentMedian),
      topDestinationPorts: [],
      topProtocols: [],
      typicalActiveHours,
      topCategories: [...categories].slice(0, 5),
      // Earliest observed day = MIN over the collected days. The query has no
      // ORDER BY, so indexing dailyStats by position is unsound; and
      // dailyStats[length-1] is the LATEST day, so firstSeen reported the
      // last-seen date — a month-old IP looked "first seen today", breaking
      // new/rare-entity logic. 'YYYY-MM-DD' sorts lexically = chronologically.
      firstSeen: [...byDay.keys()].sort()[0] ?? new Date().toISOString().slice(0, 10),
      lastUpdated: new Date().toISOString(),
      sampleDays: byDay.size,
    };
  } catch (err: any) {
    log.error(`Failed to compute baseline for ${ip}: ${err.message ?? String(err)}`, { stack: err.stack });
    return null;
  }
}

// Detect anomalies for an IP vs its baseline
export async function detectNetworkAnomalies(ip: string, tenantId: string, baseline: NetworkBaseline): Promise<NetworkAnomaly[]> {
  const anomalies: NetworkAnomaly[] = [];

  try {
    const since1h = new Date(Date.now() - 3_600_000);
    const recentLogs = await db.execute(sql`
      -- Current hour in UTC to match the baseline, which extracts the hour from a
      -- timestamp-without-time-zone column (stored UTC). NOW() is timestamptz and
      -- extracts in the session TimeZone, so a non-UTC session would offset
      -- currentHour from typicalActiveHours and misfire the off-hours detector.
      SELECT COUNT(*) as events, EXTRACT(HOUR FROM (NOW() AT TIME ZONE 'UTC')) as current_hour
      FROM security_logs
      WHERE tenant_id = ${tenantId}
        AND source_ip = ${ip}
        AND timestamp >= ${since1h}
    `).then((r: any) => (r.rows ?? r)[0]).catch(() => null);

    if (!recentLogs) return anomalies;

    const recentEvents = Number(recentLogs.events ?? 0);
    const currentHour = Number(recentLogs.current_hour ?? 0);

    // Volume spike detection: current hourly rate extrapolated to daily vs baseline.
    // Uses ROBUST statistics (median + scaled-MAD) rather than mean + stdDev so a
    // gradual "boiling-frog" ramp can't inflate the threshold and cloak a later
    // spike — the median/MAD barely move unless the majority of days are inflated
    // (which the drift detector below catches separately). Falls back to avg/stdDev
    // only when MAD is 0 (a perfectly flat baseline) so a genuine spike still fires.
    const projectedDaily = recentEvents * 24;
    const center = baseline.medianDailyEvents > 0 ? baseline.medianDailyEvents : baseline.avgDailyEvents;
    const spread = baseline.madDailyEvents > 0 ? baseline.madDailyEvents : baseline.stdDevDailyEvents;
    const threshold = center + (3 * spread);

    // Require a warm baseline before scoring volume spikes. With only 1-2 sample
    // days the spread is 0, so `center + 3*spread` collapses to the center and ANY
    // hour projecting above it fires a spurious spike — precisely for the new/rare
    // IPs this detector exists to watch. Gate on ≥7 sample days and a non-zero
    // spread (a real distribution) before firing.
    if (
      baseline.sampleDays >= 7 &&
      spread > 0 &&
      projectedDaily > threshold &&
      center > 0
    ) {
      const ratio = projectedDaily / center;
      anomalies.push({
        entityId: ip,
        anomalyType: 'volume_spike',
        severity: ratio > 10 ? 'critical' : ratio > 5 ? 'high' : ratio > 2 ? 'medium' : 'low',
        description: `Traffic volume spike: ${recentEvents} events in last hour (projected ${projectedDaily}/day vs baseline median ${center}/day)`,
        observedValue: projectedDaily,
        expectedValue: center,
        timestamp: new Date().toISOString(),
      });
    }

    // Baseline-drift detection: the "boiling frog" made visible. If the recent
    // half of the 30d window sits materially above the older reference half, the
    // baseline itself is ramping — a poisoning attempt (or a real, worth-flagging
    // change). This fires even when no single hour spikes, closing the gap the
    // robust threshold alone can't (an attacker who ramps slowly enough to keep
    // every hour under threshold still moves the recent median). Gated on a warm
    // baseline; ratio ≥ 3× older median (or newly-sustained activity from silence).
    const olderMed = baseline.olderMedianDailyEvents;
    const recentMed = baseline.recentMedianDailyEvents;
    const driftRatio = olderMed > 0 ? recentMed / olderMed : (recentMed > 0 ? Infinity : 1);
    if (baseline.sampleDays >= 7 && recentMed > 0 && driftRatio >= 3) {
      anomalies.push({
        entityId: ip,
        anomalyType: 'baseline_drift',
        severity: driftRatio >= 10 ? 'high' : 'medium',
        description: olderMed > 0
          ? `Traffic baseline ramping: recent median ${recentMed}/day is ${driftRatio.toFixed(1)}× the earlier ${olderMed}/day (possible baseline poisoning)`
          : `Traffic baseline ramping: newly-sustained ${recentMed}/day after prior silence (possible baseline poisoning)`,
        observedValue: recentMed,
        expectedValue: olderMed,
        timestamp: new Date().toISOString(),
      });
    }

    // Off-hours activity detection
    if (!baseline.typicalActiveHours.includes(currentHour) && baseline.typicalActiveHours.length > 6 && recentEvents > 10) {
      anomalies.push({
        entityId: ip,
        anomalyType: 'off_hours',
        severity: 'medium',
        description: `Activity detected at unusual hour ${currentHour}:00 (typical hours: ${baseline.typicalActiveHours.slice(0, 5).join(',')}...)`,
        observedValue: currentHour,
        expectedValue: `hours ${baseline.typicalActiveHours[0]}-${baseline.typicalActiveHours[baseline.typicalActiveHours.length - 1]}`,
        timestamp: new Date().toISOString(),
      });
    }
  } catch {}

  return anomalies;
}

// Get top active IPs for a tenant (for baseline overview)
/**
 * Estate-wide IP activity totals for the last 7 days.
 *
 * The baseline page's summary tiles were folded over getTopActiveIps(), which is
 * a TOP-N list — so "Monitored IPs" always read exactly the page size (20) no
 * matter how many distinct source IPs the tenant had, and "Avg Events / IP" was
 * the average across only the 20 busiest, inflating it by orders of magnitude.
 */
export async function getIpActivitySummary(tenantId: string): Promise<{ uniqueIps: number; totalEvents: number; avgEventsPerIp: number }> {
  try {
    const since7d = new Date(Date.now() - 7 * 86_400_000);
    const rows = await db.execute(sql`
      SELECT
        COUNT(DISTINCT source_ip)::int AS unique_ips,
        COUNT(*)::bigint               AS total_events
      FROM security_logs
      WHERE tenant_id = ${tenantId}
        AND source_ip IS NOT NULL
        AND source_ip != ''
        AND timestamp >= ${since7d}
    `).then((r: any) => r.rows ?? r).catch(() => []);
    const r = (rows as any[])[0] ?? {};
    const uniqueIps = Number(r.unique_ips) || 0;
    const totalEvents = Number(r.total_events) || 0;
    return {
      uniqueIps,
      totalEvents,
      avgEventsPerIp: uniqueIps > 0 ? Math.round(totalEvents / uniqueIps) : 0,
    };
  } catch {
    return { uniqueIps: 0, totalEvents: 0, avgEventsPerIp: 0 };
  }
}

export async function getTopActiveIps(tenantId: string, limit = 20): Promise<Array<{ ip: string; events: number; lastSeen: string }>> {
  try {
    const since7d = new Date(Date.now() - 7 * 86_400_000);
    const rows = await db.execute(sql`
      SELECT source_ip as ip, COUNT(*) as events, MAX(timestamp) as last_seen
      FROM security_logs
      WHERE tenant_id = ${tenantId}
        AND source_ip IS NOT NULL
        AND source_ip != ''
        AND timestamp >= ${since7d}
      GROUP BY source_ip
      ORDER BY COUNT(*) DESC
      LIMIT ${limit}
    `).then((r: any) => r.rows ?? r).catch(() => []);

    return (rows as any[]).map(r => ({
      ip: String(r.ip),
      events: Number(r.events),
      lastSeen: r.last_seen ? new Date(r.last_seen).toISOString() : new Date().toISOString(),
    }));
  } catch {
    return [];
  }
}
