import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Edit3,
  Trash2,
  RefreshCw,
  TrendingUp,
  TrendingDown,
  AlertTriangle,
  Activity,
  Shield,
  Globe,
  Users,
} from "lucide-react";
import {
  LineChart as RechartsLineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from "recharts";
import { BarChart as RechartsBarChart, Bar } from "recharts";
import { PieChart as RechartsPieChart, Cell, Pie } from "recharts";
import { apiRequest, tenantHeaders } from "@/lib/queryClient";

// ─── Shared types ─────────────────────────────────────────────────────────────

interface DashboardWidgetData {
  id: string;
  widgetType: string;
  title: string;
  dataSource: string;
  position: { x: number; y: number; width: number; height: number };
  configuration: any;
  filters?: any;
  refreshInterval: number;
  isVisible: boolean;
}

interface DashboardWidgetProps {
  widget: DashboardWidgetData;
  isEditing: boolean;
  onEdit: () => void;
  onDelete: () => void;
  onPositionChange: (newPosition: any) => void;
}

// ─── Color constants ──────────────────────────────────────────────────────────

// Severity + series colors come from the central chart theme, which reads
// the --sev-*/--chart-* tokens; "low" now matches the app-wide severity blue
// (badges, tables) instead of this widget's former one-off green.
import { CHART_SERIES as CHART_COLORS, SEVERITY_COLORS as SEV_COLORS } from "@/lib/chartTheme";
import { calendarParts, formatDate, formatDateTime, formatNumber, formatTick, formatTime } from "@/lib/clock";
import { useClockPreference } from "@/hooks/useClockPreference";

const MITRE_TACTICS = [
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Exfiltration",
  "Command & Control",
  "Impact",
];

const MITRE_TACTIC_KEYWORDS = MITRE_TACTICS.map(
  (tactic) => tactic.toLowerCase().replace(" & ", " ").split(" ")[0],
);

// ─── New Widget type renderers ────────────────────────────────────────────────

function MetricCardWidget({ config }: { config: any }) {
  const metricKey: string = config.metric || "open_offenses";

  const { data: statsData, isLoading } = useQuery<any>({
    queryKey: ["/api/dashboard-stats"],
    refetchInterval: config.autoRefresh ? (config.refreshInterval || 60) * 1000 : false,
  });

  const getValue = (): string => {
    if (!statsData) return "—";
    switch (metricKey) {
      case "open_offenses":
        return formatNumber((statsData.openOffenses ?? 0));
      case "critical_alerts":
        return formatNumber((statsData.severityDistribution?.critical ?? 0));
      case "ioc_count":
        return formatNumber((statsData.iocsCount ?? 0));
      case "total_logs_24h":
      case "active_users":
      case "blocked_ips":
        return "—";
      default:
        return "—";
    }
  };

  const getColor = (): string => {
    switch (metricKey) {
      case "open_offenses":
        return "text-orange-600 dark:text-orange-400";
      case "critical_alerts":
        return "text-red-600 dark:text-red-400";
      case "ioc_count":
        return "text-purple-600 dark:text-purple-400";
      default:
        return "text-blue-600 dark:text-blue-400";
    }
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground" data-testid="metric-loading">
        <RefreshCw className="h-4 w-4 animate-spin mr-2" />
        Loading...
      </div>
    );
  }

  return (
    <div className="flex flex-col items-center justify-center h-full gap-1" data-testid="metric-card-content">
      <div className={`text-4xl font-bold ${getColor()}`} data-testid="metric-value">
        {getValue()}
      </div>
      <div className="text-sm text-muted-foreground capitalize">
        {metricKey.replace(/_/g, " ")}
      </div>
    </div>
  );
}

function AlertTrendWidget({ config }: { config: any }) {
  const days: number = parseInt(config.days) || 7;
  const groupBy: string = config.groupBy || "severity";

  const { data: offensesRaw, isLoading } = useQuery<any[]>({
    queryKey: ["/api/offenses"],
    select: (data) => (Array.isArray(data) ? data : []),
  });

  // The memo lists the clock: the day labels are the bucket keys, so a
  // local/UTC change must rebuild them, not only re-render the chart.
  const { clock } = useClockPreference();
  const { chartData, seriesKeys } = useMemo(() => {
    const now = new Date();
    const dateMap: Record<string, Record<string, number>> = {};
    for (let i = days - 1; i >= 0; i--) {
      const d = new Date(now);
      d.setDate(d.getDate() - i);
      const key = formatTick(d, "day", { clock });
      dateMap[key] = {};
    }

    const keys = new Set<string>();
    (offensesRaw || []).forEach((o: any) => {
      const dayKey = formatTick(o.createdAt, "day", { clock });
      if (!dateMap[dayKey]) return;
      const groupKey =
        groupBy === "severity" ? (o.severity || "unknown") : (o.category || "unknown");
      keys.add(groupKey);
      dateMap[dayKey][groupKey] = (dateMap[dayKey][groupKey] || 0) + 1;
    });

    return {
      chartData: Object.entries(dateMap).map(([date, counts]) => ({ date, ...counts })),
      seriesKeys: Array.from(keys).slice(0, 5),
    };
  }, [offensesRaw, days, groupBy, clock]);

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground" data-testid="trend-loading">
        <RefreshCw className="h-4 w-4 animate-spin mr-2" /> Loading...
      </div>
    );
  }

  if (!offensesRaw || offensesRaw.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground" data-testid="trend-empty">
        No alert data
      </div>
    );
  }

  return (
    <div className="h-full p-1" data-testid="alert-trend-content">
      <ResponsiveContainer width="100%" height="100%">
        <RechartsLineChart data={chartData}>
          <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
          <XAxis dataKey="date" tick={{ fontSize: 10 }} />
          <YAxis tick={{ fontSize: 10 }} allowDecimals={false} />
          <Tooltip />
          <Legend wrapperStyle={{ fontSize: 10 }} />
          {seriesKeys.map((k, idx) => (
            <Line
              key={k}
              type="monotone"
              isAnimationActive={false}
              dataKey={k}
              stroke={
                groupBy === "severity"
                  ? SEV_COLORS[k] || CHART_COLORS[idx % CHART_COLORS.length]
                  : CHART_COLORS[idx % CHART_COLORS.length]
              }
              dot={false}
              strokeWidth={2}
            />
          ))}
        </RechartsLineChart>
      </ResponsiveContainer>
    </div>
  );
}

function TopSourcesWidget({ config }: { config: any }) {
  const limit: number = parseInt(config.limit) || 5;

  const { data: logsRaw, isLoading } = useQuery<any[]>(fetchSecurityLogs());

  const chartData = useMemo(() => {
    const sourceCount: Record<string, number> = {};
    (logsRaw || []).forEach((log: any) => {
      const src = log.source || log.sourceIp || log.hostname || "Unknown";
      sourceCount[src] = (sourceCount[src] || 0) + 1;
    });
    return Object.entries(sourceCount)
      .sort(([, a], [, b]) => b - a)
      .slice(0, limit)
      .map(([source, count]) => ({
        source: source.length > 15 ? source.slice(0, 15) + "…" : source,
        count,
      }));
  }, [logsRaw, limit]);

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground">
        <RefreshCw className="h-4 w-4 animate-spin mr-2" /> Loading...
      </div>
    );
  }

  if (chartData.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground" data-testid="sources-empty">
        No log source data
      </div>
    );
  }

  return (
    <div className="h-full p-1" data-testid="top-sources-content">
      <ResponsiveContainer width="100%" height="100%">
        <RechartsBarChart data={chartData} layout="vertical">
          <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
          <XAxis type="number" tick={{ fontSize: 10 }} allowDecimals={false} />
          <YAxis dataKey="source" type="category" tick={{ fontSize: 10 }} width={80} />
          <Tooltip />
          <Bar dataKey="count" fill="#6366f1" radius={[0, 3, 3, 0]} isAnimationActive={false}>
            {chartData.map((entry, i) => (
              <Cell key={entry.source} fill={CHART_COLORS[i % CHART_COLORS.length]} />
            ))}
          </Bar>
        </RechartsBarChart>
      </ResponsiveContainer>
    </div>
  );
}

function CategoryDonutWidget() {
  const { data: statsData, isLoading } = useQuery<any>({
    queryKey: ["/api/dashboard-stats"],
  });

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground">
        <RefreshCw className="h-4 w-4 animate-spin mr-2" /> Loading...
      </div>
    );
  }

  const distribution = statsData?.attackTypeDistribution || {};
  const entries = Object.entries(distribution)
    .sort(([, a], [, b]) => (b as number) - (a as number))
    .slice(0, 6);

  if (entries.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground" data-testid="donut-empty">
        No category data
      </div>
    );
  }

  const chartData = entries.map(([name, value]) => ({
    name: name.length > 14 ? name.slice(0, 14) + "…" : name,
    value: value as number,
  }));

  return (
    <div className="h-full p-1" data-testid="category-donut-content">
      <ResponsiveContainer width="100%" height="100%">
        <RechartsPieChart>
          <Pie
            data={chartData}
            cx="50%"
            cy="45%"
            innerRadius="35%"
            outerRadius="60%"
            paddingAngle={2}
            dataKey="value"
            label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
            labelLine={false}
          >
            {chartData.map((entry, i) => (
              <Cell key={entry.name} fill={CHART_COLORS[i % CHART_COLORS.length]} />
            ))}
          </Pie>
          <Tooltip />
        </RechartsPieChart>
      </ResponsiveContainer>
    </div>
  );
}

function RecentAlertsWidget({ config }: { config: any }) {
  const limit: number = parseInt(config.limit) || 5;

  const { data: offensesRaw, isLoading } = useQuery<any[]>({
    queryKey: ["/api/offenses"],
    select: (data) => (Array.isArray(data) ? data : []),
  });

  const alerts = useMemo(() => {
    // config.severity is an ARRAY (WidgetConfigurationModal). The old `=== severityFilter`
    // string compare against an array never matched, so the widget always showed zero
    // alerts. Empty array = no filter (show all); otherwise keep alerts whose severity is
    // in the selected set.
    const severityFilter: string[] = Array.isArray(config.severity) ? config.severity : [];
    let filtered = offensesRaw || [];
    if (severityFilter.length > 0) {
      filtered = filtered.filter((o: any) => severityFilter.includes(o.severity));
    }
    return filtered.slice(0, limit);
  }, [offensesRaw, config.severity, limit]);

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground">
        <RefreshCw className="h-4 w-4 animate-spin mr-2" /> Loading...
      </div>
    );
  }

  if (alerts.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-2 text-muted-foreground" data-testid="alerts-empty">
        <Shield className="h-8 w-8 opacity-40" />
        <span className="text-sm">No alerts</span>
      </div>
    );
  }

  return (
    <div className="h-full overflow-auto space-y-2 p-1" data-testid="recent-alerts-content">
      {alerts.map((alert: any, i: number) => (
        <div
          key={alert.id || i}
          className="flex items-center gap-2 p-2 rounded border border-gray-200 dark:border-gray-700 text-sm hover:bg-gray-50 dark:hover:bg-gray-800"
        >
          <div
            className="w-2 h-2 rounded-full flex-shrink-0"
            style={{ backgroundColor: SEV_COLORS[alert.severity] || "hsl(var(--muted-foreground))" }}
          />
          <div className="flex-1 min-w-0">
            {/* Offenses (this widget's data source) expose `title`, not `name` — so
                the old `alert.name` was always undefined and every row fell back to
                the verbose description. Prefer the concise title (the sibling
                recent-threats renderer below already uses `t.title`). */}
            <div className="font-medium truncate">{alert.title || alert.name || alert.description || "Security Alert"}</div>
            <div className="text-xs text-muted-foreground">
              {formatDateTime(alert.createdAt)}
            </div>
          </div>
          <Badge
            variant="outline"
            className="text-xs flex-shrink-0"
            style={{ color: SEV_COLORS[alert.severity] }}
          >
            {alert.severity || "info"}
          </Badge>
        </div>
      ))}
    </div>
  );
}

function MitreCoverageWidget() {
  const { data: offensesRaw, isLoading } = useQuery<any[]>({
    queryKey: ["/api/offenses"],
    select: (data) => (Array.isArray(data) ? data : []),
  });

  const tacticCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    MITRE_TACTICS.forEach((t) => { counts[t] = 0; });

    (offensesRaw || []).forEach((o: any) => {
      // Offenses expose `title`, not `name`; the old `o.name` was always undefined,
      // so the MITRE-tactic keyword match missed every keyword that lives in the
      // title (e.g. "Brute Force", "Lateral Movement") and under-counted the heatmap.
      const text = `${o.category || ""} ${o.description || ""} ${o.title || ""}`.toLowerCase();
      MITRE_TACTIC_KEYWORDS.forEach((kw, i) => {
        if (text.includes(kw)) {
          counts[MITRE_TACTICS[i]] += 1;
        }
      });
    });
    return counts;
  }, [offensesRaw]);

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full text-muted-foreground">
        <RefreshCw className="h-4 w-4 animate-spin mr-2" /> Loading...
      </div>
    );
  }

  const maxCount = Math.max(...Object.values(tacticCounts), 1);

  return (
    <div className="h-full overflow-auto p-1" data-testid="mitre-coverage-content">
      <div className="grid grid-cols-2 gap-1.5">
        {MITRE_TACTICS.map((tactic) => {
          const count = tacticCounts[tactic];
          const intensity = count / maxCount;
          const bg =
            count === 0
              ? "bg-gray-100 dark:bg-gray-800"
              : intensity > 0.6
              ? "bg-red-500 text-white"
              : intensity > 0.3
              ? "bg-orange-400 text-white"
              : "bg-yellow-300 dark:bg-yellow-600 text-gray-900 dark:text-white";

          return (
            <div
              key={tactic}
              className={`rounded p-1.5 text-xs font-medium flex justify-between items-center ${bg}`}
              title={`${tactic}: ${count} event${count !== 1 ? "s" : ""}`}
            >
              <span className="truncate">{tactic}</span>
              <span className="ml-1 flex-shrink-0 font-bold">{count}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ─── Gap widget renderers (these types previously fell through to a generic
//     "Widget: <type>" placeholder; each now self-fetches real data) ───────────

function WidgetLoading() {
  return (
    <div className="flex items-center justify-center h-full text-muted-foreground">
      <RefreshCw className="h-4 w-4 animate-spin mr-2" /> Loading...
    </div>
  );
}

function WidgetEmpty({ message, icon }: { message: string; icon?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center h-full gap-2 text-muted-foreground" data-testid="widget-empty">
      {icon}
      <span className="text-sm">{message}</span>
    </div>
  );
}

// One SHARED cache entry: the tag used to go into the queryKey while the URL
// was always the identical ?limit=500, so NetworkActivity, TopIps and
// TopSources each fetched, parsed and cached the same 500-row payload — and
// every refetch interval triple-fired.
function fetchSecurityLogs() {
  return {
    queryKey: ["/api/dashboard-data/security-logs", "shared500"],
    queryFn: ({ signal }: { signal: AbortSignal }) =>
      // Raw on purpose: a failure degrades to an empty widget rather than an
      // error state. Tenant-scoped all the same, or every widget fed by this
      // shared read shows the default tenant's logs.
      fetch("/api/dashboard-data/security-logs?limit=500", { credentials: "include", signal, headers: tenantHeaders() }).then((r) =>
        r.ok ? r.json() : [],
      ),
    select: (data: any) => (Array.isArray(data) ? data : []),
  };
}

function ActiveSessionsWidget({ config }: { config: any }) {
  const { data, isLoading, isError } = useQuery<any>({
    queryKey: ["/api/security/sessions/active"],
    retry: false,
    refetchInterval: config?.autoRefresh ? (config.refreshInterval || 60) * 1000 : false,
  });

  if (isLoading) return <WidgetLoading />;

  const count = isError
    ? null
    : Array.isArray(data)
    ? data.length
    : data?.sessions?.length ?? data?.count ?? data?.total ?? null;

  return (
    <div className="flex flex-col items-center justify-center h-full gap-1" data-testid="active-sessions-content">
      <Users className="h-6 w-6 text-blue-500 mb-1" />
      <div className="text-4xl font-bold text-blue-600 dark:text-blue-400">
        {count != null ? formatNumber(Number(count)) : "—"}
      </div>
      <div className="text-sm text-muted-foreground">Active Sessions</div>
    </div>
  );
}

function AttackVectorsWidget({ config }: { config: any }) {
  const limit: number = parseInt(config?.limit) || 8;
  const { data: stats, isLoading } = useQuery<any>({ queryKey: ["/api/dashboard-stats"] });

  if (isLoading) return <WidgetLoading />;

  const dist: Record<string, number> = stats?.attackTypeDistribution || stats?.attackPatterns || {};
  const chartData = Object.entries(dist)
    .sort(([, a], [, b]) => (b as number) - (a as number))
    .slice(0, limit)
    .map(([name, value]) => ({
      name: name.length > 16 ? name.slice(0, 16) + "…" : name,
      count: value as number,
    }));

  if (chartData.length === 0) return <WidgetEmpty message="No attack-vector data" />;

  return (
    <div className="h-full p-1" data-testid="attack-vectors-content">
      <ResponsiveContainer width="100%" height="100%">
        <RechartsBarChart data={chartData} layout="vertical">
          <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
          <XAxis type="number" tick={{ fontSize: 10 }} allowDecimals={false} />
          <YAxis dataKey="name" type="category" tick={{ fontSize: 10 }} width={90} />
          <Tooltip />
          <Bar dataKey="count" radius={[0, 3, 3, 0]} isAnimationActive={false}>
            {chartData.map((entry, i) => (
              <Cell key={entry.name} fill={CHART_COLORS[i % CHART_COLORS.length]} />
            ))}
          </Bar>
        </RechartsBarChart>
      </ResponsiveContainer>
    </div>
  );
}

function NetworkActivityWidget() {
  const { data: logs, isLoading } = useQuery<any[]>(fetchSecurityLogs());

  // Hour buckets are keyed by calendar hour in the chosen zone, so a log lands
  // in the bucket whose label it reads under; the memo lists the clock.
  const { clock } = useClockPreference();
  const buckets = useMemo(() => {
    const now = Date.now();
    const out: { label: string; events: number }[] = [];
    const idx: Record<string, number> = {};
    const keyOf = (v: unknown): string | null => {
      const cp = calendarParts(v, clock);
      return cp ? `${cp.year}-${cp.month}-${cp.day}-${cp.hour}` : null;
    };
    for (let i = 11; i >= 0; i--) {
      const d = new Date(now - i * 3600_000);
      idx[keyOf(d)!] = out.length;
      out.push({ label: formatTick(d, "hour", { clock }), events: 0 });
    }
    (logs || []).forEach((log: any) => {
      const key = keyOf(log.timestamp || log.createdAt);
      if (key !== null && key in idx) out[idx[key]].events += 1;
    });
    return out;
  }, [logs, clock]);

  if (isLoading) return <WidgetLoading />;

  if (!buckets.some((b) => b.events > 0)) return <WidgetEmpty message="No recent network activity" />;

  return (
    <div className="h-full p-1" data-testid="network-activity-content">
      <ResponsiveContainer width="100%" height="100%">
        <RechartsLineChart data={buckets}>
          <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
          <XAxis dataKey="label" tick={{ fontSize: 10 }} />
          <YAxis tick={{ fontSize: 10 }} allowDecimals={false} />
          <Tooltip />
          <Line type="monotone" dataKey="events" stroke="#06b6d4" strokeWidth={2} dot={false} isAnimationActive={false} />
        </RechartsLineChart>
      </ResponsiveContainer>
    </div>
  );
}

function TopIpsWidget({ config }: { config: any }) {
  const limit: number = parseInt(config?.limit) || 8;
  const { data: logs, isLoading } = useQuery<any[]>(fetchSecurityLogs());

  const rows = useMemo(() => {
    const counts: Record<string, number> = {};
    (logs || []).forEach((log: any) => {
      const ip = log.sourceIp || log.source_ip || log.srcIp || null;
      if (ip) counts[ip] = (counts[ip] || 0) + 1;
    });
    return Object.entries(counts).sort(([, a], [, b]) => b - a).slice(0, limit);
  }, [logs, limit]);

  if (isLoading) return <WidgetLoading />;

  if (rows.length === 0) return <WidgetEmpty message="No source IP data" icon={<Globe className="h-8 w-8 opacity-40" />} />;

  const max = rows[0][1];
  return (
    <div className="h-full overflow-auto p-1 space-y-1" data-testid="top-ips-content">
      {rows.map(([ip, count]) => (
        <div key={ip} className="flex items-center gap-2 text-xs">
          <span className="font-mono w-32 truncate">{ip}</span>
          <div className="flex-1 bg-gray-100 dark:bg-gray-800 rounded h-3 overflow-hidden">
            <div className="h-full bg-indigo-500" style={{ width: `${(count / max) * 100}%` }} />
          </div>
          <span className="w-8 text-right font-medium">{count}</span>
        </div>
      ))}
    </div>
  );
}

function ThreatMapWidget() {
  // Event geo-coordinates aren't captured, so this surfaces the top originating
  // sources — the closest available proxy for a geographic threat map.
  const { data: stats, isLoading } = useQuery<any>({ queryKey: ["/api/dashboard-stats"] });

  if (isLoading) return <WidgetLoading />;

  const events: any[] = Array.isArray(stats?.threatEvents) ? stats.threatEvents : [];
  const counts: Record<string, number> = {};
  events.forEach((e) => {
    const src = e.source || "Unknown";
    counts[src] = (counts[src] || 0) + 1;
  });
  const rows = Object.entries(counts).sort(([, a], [, b]) => b - a).slice(0, 8);

  if (rows.length === 0) return <WidgetEmpty message="No geographic threat data" icon={<Globe className="h-8 w-8 opacity-40" />} />;

  return (
    <div className="h-full overflow-auto p-1" data-testid="threat-map-content">
      <div className="flex items-center gap-1 text-xs text-muted-foreground mb-2">
        <Globe className="h-3 w-3" /> Top threat origins
      </div>
      <div className="space-y-1">
        {rows.map(([src, count]) => (
          <div
            key={src}
            className="flex items-center justify-between text-xs p-1.5 rounded border border-gray-200 dark:border-gray-700"
          >
            <span className="font-mono truncate">{src}</span>
            <Badge variant="outline" className="text-xs">{count}</Badge>
          </div>
        ))}
      </div>
    </div>
  );
}

function SecurityPostureWidget() {
  const { data: stats, isLoading } = useQuery<any>({ queryKey: ["/api/dashboard-stats"] });

  if (isLoading) return <WidgetLoading />;

  const sev = stats?.severityDistribution || { critical: 0, high: 0, medium: 0, low: 0 };
  const open = stats?.openOffenses ?? 0;
  const penalty = sev.critical * 15 + sev.high * 7 + sev.medium * 3 + sev.low * 1;
  const score = Math.max(0, Math.min(100, 100 - penalty));
  const color = score >= 80 ? "text-green-600" : score >= 50 ? "text-yellow-600" : "text-red-600";
  const label = score >= 80 ? "Healthy" : score >= 50 ? "At Risk" : "Critical";

  return (
    <div className="flex flex-col items-center justify-center h-full gap-2 p-2" data-testid="security-posture-content">
      <Shield className={`h-6 w-6 ${color}`} />
      <div className={`text-4xl font-bold ${color}`}>{score}</div>
      <Badge variant={score >= 80 ? "default" : score >= 50 ? "secondary" : "destructive"}>{label}</Badge>
      <div className="text-xs text-muted-foreground">
        {formatNumber(Number(open))} open offense{open !== 1 ? "s" : ""}
      </div>
    </div>
  );
}

function TrendIndicatorWidget({ config }: { config: any }) {
  const { data: offenses, isLoading } = useQuery<any[]>({
    queryKey: ["/api/offenses"],
    select: (data) => (Array.isArray(data) ? data : []),
  });

  const { cur, prev, delta, pct } = useMemo(() => {
    const now = Date.now();
    const dayMs = 24 * 3600_000;
    let cur = 0;
    let prev = 0;
    (offenses || []).forEach((o: any) => {
      const t = new Date(o.createdAt).getTime();
      if (isNaN(t)) return;
      if (t >= now - dayMs) cur++;
      else if (t >= now - 2 * dayMs) prev++;
    });
    const delta = cur - prev;
    const pct = prev === 0 ? (cur > 0 ? 100 : 0) : Math.round((delta / prev) * 100);
    return { cur, prev, delta, pct };
  }, [offenses]);

  if (isLoading) return <WidgetLoading />;
  const up = delta > 0;
  // For offense volume, an upward trend is the bad direction.
  const color = delta === 0 ? "text-muted-foreground" : up ? "text-red-600" : "text-green-600";
  const Icon = up ? TrendingUp : TrendingDown;

  return (
    <div className="flex flex-col items-center justify-center h-full gap-1" data-testid="trend-indicator-content">
      <div className={`flex items-center gap-1 ${color}`}>
        <Icon className="h-6 w-6" />
        <span className="text-3xl font-bold">
          {pct > 0 ? "+" : ""}
          {pct}%
        </span>
      </div>
      <div className="text-sm text-muted-foreground">{config?.title || "Offense Trend"} (24h)</div>
      <div className="text-xs text-muted-foreground">
        {cur} now vs {prev} prior
      </div>
    </div>
  );
}

// ─── New widget type set ──────────────────────────────────────────────────────

const NEW_WIDGET_TYPES = new Set([
  "metric_card",
  "alert_trend_chart",
  "top_sources_bar_chart",
  "category_donut_chart",
  "recent_alerts_list",
  "mitre_coverage_heatmap",
  // Gap widget types — self-fetch their own data, so they skip the generic
  // /api/dashboard-data/<source> query (which would otherwise be disabled-gated).
  "active-sessions-metric",
  "attack-vectors-chart",
  "network-activity-chart",
  "top-ips-table",
  "threat-map",
  "security-posture",
  "trend-indicator",
]);

// ─── Legacy renderers ─────────────────────────────────────────────────────────

function renderLegacyContent(widget: DashboardWidgetData, widgetData: any) {
  switch (widget.widgetType) {
    case "threat-score-metric": {
      const items = Array.isArray(widgetData) ? widgetData : [];
      const avg =
        items.length > 0
          ? items.reduce((s: number, i: any) => s + parseFloat(i.threatScore || 0), 0) / items.length
          : 0;
      const color = avg > 7 ? "text-red-600" : avg > 4 ? "text-yellow-600" : "text-green-600";
      return (
        <div className="flex flex-col items-center justify-center h-full" data-testid="threat-score-content">
          <div className={`text-4xl font-bold ${color}`}>{avg.toFixed(1)}</div>
          <div className="text-sm text-muted-foreground">Threat Score</div>
          <Badge variant={avg > 7 ? "destructive" : avg > 4 ? "secondary" : "default"}>
            {avg > 7 ? "High Risk" : avg > 4 ? "Medium Risk" : "Low Risk"}
          </Badge>
        </div>
      );
    }
    case "critical-alerts-metric": {
      const cnt = Array.isArray(widgetData)
        ? widgetData.filter((i: any) => i.severity === "critical").length
        : 0;
      return (
        <div className="flex flex-col items-center justify-center h-full" data-testid="critical-alerts-content">
          <div className="text-4xl font-bold text-red-600">{cnt}</div>
          <div className="text-sm text-muted-foreground">Critical Alerts</div>
          {cnt > 0 && (
            <div className="flex items-center gap-1 text-red-600 text-xs">
              <TrendingUp className="h-3 w-3" /> Active
            </div>
          )}
        </div>
      );
    }
    case "logs-processed-metric": {
      const lc = widgetData?.logsProcessed || 0;
      return (
        <div className="flex flex-col items-center justify-center h-full" data-testid="logs-processed-content">
          <div className="text-4xl font-bold text-blue-600">{formatNumber(lc)}</div>
          <div className="text-sm text-muted-foreground">Logs Processed</div>
          <div className="text-xs text-muted-foreground">Last 24h</div>
        </div>
      );
    }
    case "threat-timeline-chart": {
      if (!Array.isArray(widgetData) || widgetData.length === 0)
        return <div className="flex items-center justify-center h-full text-muted-foreground">No data available</div>;
      const cd = widgetData.map((i: any) => ({
        time: formatDate(i.createdAt),
        threats: 1,
        score: parseFloat(i.threatScore || 0),
      }));
      return (
        <div className="h-full p-2" data-testid="threat-timeline-content">
          <ResponsiveContainer width="100%" height="100%">
            <RechartsLineChart data={cd}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="time" />
              <YAxis />
              <Tooltip />
              <Line type="monotone" dataKey="threats" stroke="#8884d8" isAnimationActive={false} />
            </RechartsLineChart>
          </ResponsiveContainer>
        </div>
      );
    }
    case "threat-severity-chart": {
      if (!Array.isArray(widgetData) || widgetData.length === 0)
        return <div className="flex items-center justify-center h-full text-muted-foreground">No data available</div>;
      const sc = widgetData.reduce((acc: any, i: any) => {
        acc[i.severity] = (acc[i.severity] || 0) + 1;
        return acc;
      }, {});
      const pd = Object.entries(sc).map(([name, value]) => ({
        name,
        value,
        fill: SEV_COLORS[name] || "hsl(var(--muted-foreground))",
      }));
      return (
        <div className="h-full p-2" data-testid="threat-severity-content">
          <ResponsiveContainer width="100%" height="100%">
            <RechartsPieChart>
              <Pie data={pd} cx="50%" cy="50%" outerRadius={80} dataKey="value" label isAnimationActive={false}>
                {pd.map((e, i) => (
                  <Cell key={i} fill={(e as any).fill} />
                ))}
              </Pie>
              <Tooltip />
            </RechartsPieChart>
          </ResponsiveContainer>
        </div>
      );
    }
    case "recent-threats-table": {
      if (!Array.isArray(widgetData) || widgetData.length === 0)
        return <div className="flex items-center justify-center h-full text-muted-foreground">No threats detected</div>;
      return (
        <div className="h-full overflow-auto" data-testid="recent-threats-content">
          <div className="space-y-2 p-2">
            {widgetData.slice(0, widget.configuration?.limit || 10).map((t: any, i: number) => (
              <div key={t.id || i} className="flex items-center justify-between p-2 border rounded">
                <div className="flex-1 min-w-0">
                  <div className="font-medium text-sm truncate">{t.title}</div>
                  <div className="text-xs text-muted-foreground truncate">{t.description}</div>
                </div>
                <Badge variant={t.severity === "critical" ? "destructive" : "secondary"}>{t.severity}</Badge>
              </div>
            ))}
          </div>
        </div>
      );
    }
    case "security-logs-table": {
      if (!Array.isArray(widgetData) || widgetData.length === 0)
        return <div className="flex items-center justify-center h-full text-muted-foreground">No security logs</div>;
      return (
        <div className="h-full overflow-auto" data-testid="security-logs-content">
          <div className="space-y-1 p-2">
            {widgetData.slice(0, widget.configuration?.limit || 20).map((log: any, i: number) => (
              <div key={log.id || i} className="flex items-center gap-2 p-1 text-xs border-b">
                <div className="text-muted-foreground">
                  {formatTime(log.timestamp || log.createdAt)}
                </div>
                <div className="flex-1 truncate">{log.event || log.title}</div>
                <Badge variant="outline" className="text-xs">{log.severity || "info"}</Badge>
              </div>
            ))}
          </div>
        </div>
      );
    }
    default:
      return (
        <div className="flex flex-col items-center justify-center h-full text-muted-foreground" data-testid="default-widget-content">
          <Activity className="h-8 w-8 mb-2" />
          <div className="text-sm">Widget: {widget.widgetType}</div>
          {widgetData && (
            <div className="text-xs mt-1">
              {Array.isArray(widgetData) ? `${widgetData.length} items` : "Data loaded"}
            </div>
          )}
        </div>
      );
  }
}

// ─── Main component ───────────────────────────────────────────────────────────

export function DashboardWidget({
  widget,
  isEditing,
  onEdit,
  onDelete,
}: DashboardWidgetProps) {
  const [refreshKey, setRefreshKey] = useState(0);

  const isNewType = NEW_WIDGET_TYPES.has(widget.widgetType);

  // configuration is a raw jsonb column typed `any` — a null/non-object value on
  // one widget would otherwise throw on `.limit` etc. and crash the whole
  // dashboard render.
  const cfg = widget.configuration ?? {};

  const {
    data: widgetData,
    isLoading,
    error,
    refetch,
    dataUpdatedAt,
  } = useQuery({
    // The queryFn builds the request URL from configuration.limit/severity/timeRange,
    // so those MUST be in the key — otherwise editing a widget's config (which
    // refetches the widgets list and re-renders with the new configuration but the
    // same widget.id) leaves the data query key unchanged and React Query serves the
    // previous filter's cached data for up to the 5-min default staleTime.
    queryKey: [`/api/dashboard-data/${widget.dataSource}`, widget.id, cfg.limit, Array.isArray(cfg.severity) ? cfg.severity.join(",") : cfg.severity, cfg.timeRange],
    queryFn: () => {
      const params = new URLSearchParams();
      if (cfg.limit) params.append("limit", cfg.limit.toString());
      // The AI generator's prompt and the keyword templates both write
      // severity as a STRING ('critical', 'high,critical'); only hand-built
      // widgets carry an array. `.join` on a string threw and the widget
      // never rendered (2026-10-09).
      if (cfg.severity?.length > 0)
        params.append("severity", Array.isArray(cfg.severity) ? cfg.severity.join(",") : String(cfg.severity));
      if (cfg.timeRange) params.append("timeRange", cfg.timeRange);
      const url = `/api/dashboard-data/${widget.dataSource}${params.toString() ? "?" + params.toString() : ""}`;
      return apiRequest(url, "GET").then((r: Response) => r.json());
    },
    enabled: widget.isVisible && !isNewType,
    refetchInterval:
      !isNewType && cfg.autoRefresh ? widget.refreshInterval * 1000 : false,
  });

  const handleRefresh = () => {
    setRefreshKey((p) => p + 1);
    if (!isNewType) refetch();
  };

  const renderContent = () => {
    // New dedicated widget types
    switch (widget.widgetType) {
      case "metric_card":
        return <MetricCardWidget config={cfg} />;
      case "alert_trend_chart":
        return <AlertTrendWidget config={cfg} />;
      case "top_sources_bar_chart":
        return <TopSourcesWidget config={cfg} />;
      case "category_donut_chart":
        return <CategoryDonutWidget />;
      case "recent_alerts_list":
        return <RecentAlertsWidget config={cfg} />;
      case "mitre_coverage_heatmap":
        return <MitreCoverageWidget />;
      case "active-sessions-metric":
        return <ActiveSessionsWidget config={cfg} />;
      case "attack-vectors-chart":
        return <AttackVectorsWidget config={cfg} />;
      case "network-activity-chart":
        return <NetworkActivityWidget />;
      case "top-ips-table":
        return <TopIpsWidget config={cfg} />;
      case "threat-map":
        return <ThreatMapWidget />;
      case "security-posture":
        return <SecurityPostureWidget />;
      case "trend-indicator":
        return <TrendIndicatorWidget config={cfg} />;
      default:
        break;
    }

    // Legacy widget types
    if (isLoading) {
      return (
        <div className="flex items-center justify-center h-full" data-testid="widget-loading">
          <RefreshCw className="h-4 w-4 animate-spin mr-2 text-muted-foreground" /> Loading...
        </div>
      );
    }

    if (error) {
      return (
        <div className="flex items-center justify-center h-full" data-testid="widget-error">
          <div className="text-center text-muted-foreground">
            <AlertTriangle className="h-8 w-8 mx-auto mb-2" />
            <div className="text-sm">Failed to load data</div>
            <Button variant="outline" size="sm" onClick={handleRefresh} className="mt-2" data-testid="button-retry-widget">
              Retry
            </Button>
          </div>
        </div>
      );
    }

    return renderLegacyContent(widget, widgetData);
  };

  return (
    <Card
      className={`h-full flex flex-col ${isEditing ? "ring-2 ring-blue-200" : ""}`}
      data-testid={`dashboard-widget-${widget.id}`}
    >
      <CardHeader className="pb-2 px-3 py-2 flex-shrink-0">
        <div className="flex items-center justify-between">
          <CardTitle className="text-sm font-medium truncate" data-testid="widget-title">
            {widget.title}
          </CardTitle>
          <div className="flex items-center gap-1 flex-shrink-0">
            {isEditing && (
              <>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={onEdit}
                  className="h-6 w-6 p-0"
                  data-testid="button-edit-widget"
                  aria-label="Edit widget"
                  title="Edit widget"
                >
                  <Edit3 className="h-3 w-3" />
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={onDelete}
                  className="h-6 w-6 p-0 text-red-600"
                  data-testid="button-delete-widget"
                  aria-label="Delete widget"
                  title="Delete widget"
                >
                  <Trash2 className="h-3 w-3" />
                </Button>
              </>
            )}
            <Button
              variant="ghost"
              size="sm"
              onClick={handleRefresh}
              className="h-6 w-6 p-0"
              data-testid="button-refresh-widget"
              aria-label="Refresh widget"
              title="Refresh widget"
            >
              <RefreshCw className="h-3 w-3" />
            </Button>
          </div>
        </div>
        {cfg.autoRefresh && dataUpdatedAt > 0 && (
          <div className="text-xs text-muted-foreground">
            Updated: {formatTime(dataUpdatedAt)}
          </div>
        )}
      </CardHeader>

      <CardContent className="flex-1 p-3 pt-0 min-h-0">{renderContent()}</CardContent>
    </Card>
  );
}
