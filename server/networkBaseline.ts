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

export interface NetworkBaseline {
  entityId: string;  // IP address or subnet CIDR
  entityType: 'ip' | 'subnet';
  tenantId: string;
  avgDailyEvents: number;
  stdDevDailyEvents: number;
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
  anomalyType: 'volume_spike' | 'new_port' | 'off_hours' | 'new_destination' | 'protocol_change';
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

    // Typical hours are frequency-weighted (recurring on ≥20% of days), not the
    // union of every hour ever seen — so a stray 03:00 event no longer pollutes
    // the baseline and 24/7 hosts don't swallow all 24 hours. See helper.
    const typicalActiveHours = selectTypicalActiveHours(
      (dailyStats as any[]).map((row) => ({ day: String(row.day), hour: Number(row.hour) })),
    );

    const dailyCounts = [...byDay.values()];
    const n = Math.max(dailyCounts.length, 1);
    const avg = dailyCounts.reduce((a, b) => a + b, 0) / n;
    // `(d * d)` instead of `Math.pow(d, 2)` — same result, ~2× faster
    // inside the reduce, no function-call overhead per element.
    const variance = dailyCounts.reduce((acc, v) => { const d = v - avg; return acc + d * d; }, 0) / n;
    const stdDev = Math.sqrt(variance);

    return {
      entityId: ip,
      entityType: 'ip',
      tenantId,
      avgDailyEvents: Math.round(avg),
      stdDevDailyEvents: Math.round(stdDev),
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

    // Volume spike detection: current hourly rate extrapolated to daily vs baseline
    const projectedDaily = recentEvents * 24;
    const threshold = baseline.avgDailyEvents + (3 * baseline.stdDevDailyEvents);

    // Require a warm baseline before scoring volume spikes. With only 1-2 sample
    // days the population stddev is 0, so `avg + 3*stdDev` collapses to the mean
    // and ANY hour projecting above average fires a spurious spike — precisely for
    // the new/rare IPs this detector exists to watch. Gate on ≥7 sample days and a
    // non-zero stddev (a real spread) before firing.
    if (
      baseline.sampleDays >= 7 &&
      baseline.stdDevDailyEvents > 0 &&
      projectedDaily > threshold &&
      baseline.avgDailyEvents > 0
    ) {
      const ratio = projectedDaily / baseline.avgDailyEvents;
      anomalies.push({
        entityId: ip,
        anomalyType: 'volume_spike',
        severity: ratio > 10 ? 'critical' : ratio > 5 ? 'high' : ratio > 2 ? 'medium' : 'low',
        description: `Traffic volume spike: ${recentEvents} events in last hour (projected ${projectedDaily}/day vs baseline ${baseline.avgDailyEvents}/day)`,
        observedValue: projectedDaily,
        expectedValue: baseline.avgDailyEvents,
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
