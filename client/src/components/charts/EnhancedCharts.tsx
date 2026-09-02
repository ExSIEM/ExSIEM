import { useState, useEffect } from "react";
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  LineChart,
  Line,
  PieChart,
  Pie,
  Cell,
  RadarChart,
  Radar,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
  ResponsiveContainer,
  XAxis,
  YAxis,
  Tooltip,
  Legend,
  CartesianGrid,
  ComposedChart,
  Scatter,
} from "recharts";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

// Colors come from the central chart theme (client/src/lib/chartTheme.ts),
// which reads the --chart-*/--sev-* tokens — so charts follow the active
// theme and recolor from index.css like everything else.
import { CHART_SERIES as CHART_COLORS, SEVERITY_COLORS } from "@/lib/chartTheme";

interface GaugeChartProps {
  value: number;
  max?: number;
  title: string;
  subtitle?: string;
  thresholds?: { low: number; medium: number; high: number };
  size?: "sm" | "md" | "lg";
}

export function SecurityGauge({ 
  value, 
  max = 100, 
  title, 
  subtitle,
  thresholds = { low: 30, medium: 60, high: 80 },
  size = "md"
}: GaugeChartProps) {
  const percentage = Math.min((value / max) * 100, 100);
  const rotation = (percentage / 100) * 180 - 90;
  
  const getColor = () => {
    if (percentage >= thresholds.high) return SEVERITY_COLORS.critical;
    if (percentage >= thresholds.medium) return SEVERITY_COLORS.medium;
    // Below the medium threshold the gauge reports health, not severity — the
    // old local palette's green "low", now the success token.
    if (percentage >= thresholds.low) return "hsl(var(--success))";
    return SEVERITY_COLORS.info;
  };

  const sizeClasses = {
    sm: "h-24 w-24",
    md: "h-32 w-32",
    lg: "h-40 w-40"
  };

  const textSizes = {
    sm: "text-lg",
    md: "text-2xl",
    lg: "text-3xl"
  };

  return (
    <div className="flex flex-col items-center">
      <div className={cn("relative", sizeClasses[size])}>
        <svg viewBox="0 0 100 60" className="w-full h-full">
          <path
            d="M 10 50 A 40 40 0 0 1 90 50"
            fill="none"
            stroke="currentColor"
            strokeWidth="8"
            className="text-gray-200 dark:text-gray-700"
          />
          <path
            d="M 10 50 A 40 40 0 0 1 90 50"
            fill="none"
            stroke={getColor()}
            strokeWidth="8"
            strokeDasharray={`${percentage * 1.26} 126`}
            strokeLinecap="round"
            className="transition-all duration-1000 ease-out"
          />
          <line
            x1="50"
            y1="50"
            x2="50"
            y2="20"
            stroke={getColor()}
            strokeWidth="2"
            strokeLinecap="round"
            transform={`rotate(${rotation}, 50, 50)`}
            className="transition-all duration-1000 ease-out"
          />
          <circle cx="50" cy="50" r="4" fill={getColor()} />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-end pb-1">
          <span className={cn("font-bold", textSizes[size])} style={{ color: getColor() }}>
            {value}
          </span>
        </div>
      </div>
      <span className="text-sm font-medium text-gray-700 dark:text-gray-300 mt-1">{title}</span>
      {subtitle && <span className="text-xs text-gray-500 dark:text-gray-400">{subtitle}</span>}
    </div>
  );
}

interface SparklineProps {
  data: number[];
  color?: string;
  height?: number;
  showDots?: boolean;
  trend?: "up" | "down" | "neutral";
}

export function Sparkline({
  data,
  color = "#06b6d4",
  height = 30,
  showDots = false,
  trend
}: SparklineProps) {
  const trendColor = trend === "up" ? "#22c55e" : trend === "down" ? "#ef4444" : color;
  const gradientId = `sparkGradient-${color.replace('#', '').replace(/[^a-zA-Z0-9]/g, '')}`;

  // Recharts emits <path d="Z" /> for an empty data array, which throws a
  // browser console error ("Expected moveto path command"). Synthesize a
  // flat baseline of two zero points so the chart degrades gracefully.
  const chartData = data.length === 0
    ? [{ value: 0, index: 0 }, { value: 0, index: 1 }]
    : data.length === 1
      ? [{ value: data[0], index: 0 }, { value: data[0], index: 1 }]
      : data.map((value, index) => ({ value, index }));

  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={chartData} margin={{ top: 2, right: 2, left: 2, bottom: 2 }}>
        <defs>
          <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={trendColor} stopOpacity={0.3} />
            <stop offset="100%" stopColor={trendColor} stopOpacity={0} />
          </linearGradient>
        </defs>
        <Area
          type="monotone"
          dataKey="value"
          stroke={trendColor}
          strokeWidth={1.5}
          fill={`url(#${gradientId})`}
          dot={showDots}
          isAnimationActive={false}
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}

interface ThreatHeatmapProps {
  data: { hour: number; day: string; value: number }[];
  title?: string;
}

export function ThreatHeatmap({ data, title = "Threat Activity Heatmap" }: ThreatHeatmapProps) {
  const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
  const hours = Array.from({ length: 24 }, (_, i) => i);
  
  const getIntensityColor = (value: number) => {
    if (value === 0) return "bg-gray-100 dark:bg-gray-800";
    if (value < 5) return "bg-cyan-100 dark:bg-cyan-900/30";
    if (value < 15) return "bg-cyan-300 dark:bg-cyan-700/50";
    if (value < 30) return "bg-yellow-300 dark:bg-yellow-600/50";
    if (value < 50) return "bg-orange-400 dark:bg-orange-600/60";
    return "bg-red-500 dark:bg-red-600/70";
  };

  const getValue = (day: string, hour: number) => {
    const entry = data.find(d => d.day === day && d.hour === hour);
    return entry?.value || 0;
  };

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base flex items-center gap-2">
          {title}
          <Badge variant="outline" className="text-xs">7 days</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="flex gap-1">
          <div className="flex flex-col gap-1 text-xs text-gray-500 dark:text-gray-400 pr-1">
            {days.map(day => (
              <div key={day} className="h-4 flex items-center justify-end w-8">{day}</div>
            ))}
          </div>
          <div className="flex-1 min-w-0 overflow-x-auto">
            <div className="flex gap-0.5 min-w-max">
              {hours.map(hour => (
                <div key={hour} className="flex flex-col gap-0.5">
                  <div className="text-[10px] text-gray-400 text-center h-3">
                    {hour % 4 === 0 ? `${hour}h` : ""}
                  </div>
                  {days.map(day => {
                    const value = getValue(day, hour);
                    return (
                      <div
                        key={`${day}-${hour}`}
                        className={cn(
                          "w-3 h-4 rounded-sm transition-colors cursor-pointer hover:ring-1 hover:ring-cyan-400",
                          getIntensityColor(value)
                        )}
                        title={`${day} ${hour}:00 - ${value} threats`}
                      />
                    );
                  })}
                </div>
              ))}
            </div>
          </div>
        </div>
        <div className="flex items-center justify-end gap-2 mt-3 text-xs text-gray-500 dark:text-gray-400">
          <span>Less</span>
          <div className="flex gap-0.5">
            <div className="w-3 h-3 rounded-sm bg-gray-100 dark:bg-gray-800" />
            <div className="w-3 h-3 rounded-sm bg-cyan-100 dark:bg-cyan-900/30" />
            <div className="w-3 h-3 rounded-sm bg-cyan-300 dark:bg-cyan-700/50" />
            <div className="w-3 h-3 rounded-sm bg-yellow-300 dark:bg-yellow-600/50" />
            <div className="w-3 h-3 rounded-sm bg-orange-400 dark:bg-orange-600/60" />
            <div className="w-3 h-3 rounded-sm bg-red-500 dark:bg-red-600/70" />
          </div>
          <span>More</span>
        </div>
      </CardContent>
    </Card>
  );
}

interface ThreatRadarProps {
  data: { category: string; current: number; previous: number }[];
  title?: string;
}

export function ThreatRadarChart({ data, title = "Threat Categories" }: ThreatRadarProps) {
  // Recharts radar emits a broken <path d="Z" /> for empty data — substitute
  // 3 zero-value categories so the spider web shape renders cleanly.
  const safeData = data.length >= 3 ? data : [
    ...data,
    ...Array.from({ length: Math.max(0, 3 - data.length) }, () => ({ category: "", current: 0, previous: 0 })),
  ];
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base flex items-center justify-between">
          {title}
          <div className="flex gap-3 text-xs">
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-full bg-cyan-500" />
              Current
            </span>
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-full bg-purple-500" />
              Previous
            </span>
          </div>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <ResponsiveContainer width="100%" height={280}>
          <RadarChart data={safeData} margin={{ top: 20, right: 30, bottom: 20, left: 30 }}>
            <PolarGrid stroke="#374151" />
            <PolarAngleAxis 
              dataKey="category" 
              tick={{ fill: "#9ca3af", fontSize: 11 }}
            />
            <PolarRadiusAxis 
              angle={30} 
              domain={[0, 100]} 
              tick={{ fill: "#6b7280", fontSize: 10 }}
            />
            <Radar
              name="Current"
              dataKey="current"
              stroke="#06b6d4"
              fill="#06b6d4"
              fillOpacity={0.3}
              strokeWidth={2}
              isAnimationActive={false}
            />
            <Radar
              name="Previous"
              dataKey="previous"
              stroke="#8b5cf6"
              fill="#8b5cf6"
              fillOpacity={0.1}
              strokeWidth={2}
              strokeDasharray="5 5"
              isAnimationActive={false}
            />
            <Tooltip 
              contentStyle={{ 
                backgroundColor: "#1f2937", 
                border: "1px solid #374151",
                borderRadius: "8px"
              }}
            />
          </RadarChart>
        </ResponsiveContainer>
      </CardContent>
    </Card>
  );
}

interface SeverityDistributionProps {
  data: { severity: string; count: number }[];
  title?: string;
  showLegend?: boolean;
}

export function SeverityDonut({ 
  data, 
  title = "Severity Distribution",
  showLegend = true 
}: SeverityDistributionProps) {
  const total = data.reduce((sum, d) => sum + d.count, 0);
  // Empty pie slices throw the same <path d="Z" /> SVG error. When totals
  // are zero, show a placeholder slice so the chart degrades gracefully.
  const safeData = total > 0 ? data : [{ severity: "none", count: 1 }];

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">{title}</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="flex items-center">
          <ResponsiveContainer width="60%" height={180}>
            <PieChart>
              <Pie
                data={safeData}
                cx="50%"
                cy="50%"
                innerRadius={45}
                outerRadius={70}
                paddingAngle={3}
                dataKey="count"
                isAnimationActive={false}
              >
                {safeData.map((entry, index) => (
                  <Cell
                    key={entry.severity}
                    fill={total > 0 ? (SEVERITY_COLORS[entry.severity as keyof typeof SEVERITY_COLORS] || CHART_COLORS[index]) : "hsl(var(--muted))"}
                    stroke="transparent"
                  />
                ))}
              </Pie>
              <Tooltip
                formatter={(value: number) => [total > 0 ? `${value} (${((value/total)*100).toFixed(1)}%)` : "No data", "Count"]}
                contentStyle={{ 
                  backgroundColor: "#1f2937", 
                  border: "1px solid #374151",
                  borderRadius: "8px"
                }}
              />
            </PieChart>
          </ResponsiveContainer>
          {showLegend && (
            <div className="flex-1 space-y-2">
              {data.map((entry) => (
                <div key={entry.severity} className="flex items-center justify-between text-sm">
                  <div className="flex items-center gap-2">
                    <div 
                      className="w-3 h-3 rounded-full"
                      style={{ backgroundColor: SEVERITY_COLORS[entry.severity as keyof typeof SEVERITY_COLORS] }}
                    />
                    <span className="capitalize text-gray-600 dark:text-gray-400">{entry.severity}</span>
                  </div>
                  <span className="font-medium">{entry.count}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

interface TrendChartProps {
  data: { date: string; threats: number; resolved: number; pending: number }[];
  title?: string;
  height?: number;
}

export function ThreatTrendChart({ data, title = "Threat Trends", height = 300 }: TrendChartProps) {
  // Recharts ComposedChart with empty data emits <path d="Z" /> which throws
  // a browser console error. Substitute a flat baseline so the chart degrades
  // gracefully — the empty state still looks like an empty chart.
  const safeData = data.length > 0 ? data : [
    { date: "", threats: 0, resolved: 0, pending: 0 },
    { date: "", threats: 0, resolved: 0, pending: 0 },
  ];
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base flex items-center justify-between">
          {title}
          <div className="flex gap-3 text-xs">
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-full bg-red-500" />
              Threats
            </span>
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-full bg-green-500" />
              Resolved
            </span>
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-full bg-yellow-500" />
              Pending
            </span>
          </div>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <ResponsiveContainer width="100%" height={height}>
          <ComposedChart data={safeData} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
            <defs>
              <linearGradient id="threatGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#ef4444" stopOpacity={0.3} />
                <stop offset="100%" stopColor="#ef4444" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="resolvedGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#22c55e" stopOpacity={0.3} />
                <stop offset="100%" stopColor="#22c55e" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#374151" opacity={0.3} />
            <XAxis 
              dataKey="date" 
              tick={{ fill: "#9ca3af", fontSize: 11 }}
              axisLine={{ stroke: "#374151" }}
            />
            <YAxis 
              tick={{ fill: "#9ca3af", fontSize: 11 }}
              axisLine={{ stroke: "#374151" }}
            />
            <Tooltip
              contentStyle={{ 
                backgroundColor: "#1f2937", 
                border: "1px solid #374151",
                borderRadius: "8px"
              }}
            />
            <Area
              type="monotone"
              dataKey="threats"
              stroke="#ef4444"
              strokeWidth={2}
              fill="url(#threatGradient)"
              isAnimationActive={false}
            />
            <Line
              type="monotone"
              dataKey="resolved"
              stroke="#22c55e"
              strokeWidth={2}
              dot={false}
              isAnimationActive={false}
            />
            <Line
              type="monotone"
              dataKey="pending"
              stroke="#eab308"
              strokeWidth={2}
              strokeDasharray="5 5"
              dot={false}
              isAnimationActive={false}
            />
          </ComposedChart>
        </ResponsiveContainer>
      </CardContent>
    </Card>
  );
}

interface MetricCardProps {
  title: string;
  value: string | number;
  change?: number;
  changeLabel?: string;
  icon: React.ReactNode;
  trend?: number[];
  status?: "good" | "warning" | "critical" | "neutral";
}

export function EnhancedMetricCard({
  title,
  value,
  change,
  changeLabel = "vs last period",
  icon,
  trend,
  status = "neutral"
}: MetricCardProps) {
  const statusColors = {
    good: "border-l-green-500",
    warning: "border-l-yellow-500",
    critical: "border-l-red-500",
    neutral: "border-l-cyan-500"
  };

  const changeColor = change && change > 0 ? "text-green-500" : change && change < 0 ? "text-red-500" : "text-gray-500 dark:text-gray-400";
  const changeIcon = change && change > 0 ? "↑" : change && change < 0 ? "↓" : "";

  return (
    <Card className={cn("border-l-4", statusColors[status])}>
      <CardContent className="p-4">
        <div className="flex items-start justify-between">
          <div className="flex-1">
            <p className="text-sm text-gray-500 dark:text-gray-400">{title}</p>
            <p className="text-2xl font-bold mt-1">{value}</p>
            {change !== undefined && (
              <p className={cn("text-xs mt-1", changeColor)}>
                {changeIcon} {Math.abs(change)}% {changeLabel}
              </p>
            )}
          </div>
          <div className="p-2 bg-gray-100 dark:bg-gray-800 rounded-lg">
            {icon}
          </div>
        </div>
        {trend && trend.length > 0 && (
          <div className="mt-3">
            <Sparkline data={trend} trend={change ? (change > 0 ? "up" : "down") : "neutral"} />
          </div>
        )}
      </CardContent>
    </Card>
  );
}

interface TimelineEventProps {
  events: {
    id: string;
    timestamp: Date;
    type: string;
    severity: "low" | "medium" | "high" | "critical";
    title: string;
    description: string;
  }[];
  title?: string;
  maxItems?: number;
}

export function ThreatTimeline({ events, title = "Recent Activity", maxItems = 6 }: TimelineEventProps) {
  const displayEvents = events.slice(0, maxItems);

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base flex items-center justify-between">
          {title}
          <Badge variant="outline">{events.length} events</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="relative">
          <div className="absolute left-2 top-0 bottom-0 w-0.5 bg-gray-200 dark:bg-gray-700" />
          <div className="space-y-4">
            {displayEvents.map((event, index) => (
              <div key={event.id} className="relative pl-8">
                <div 
                  className={cn(
                    "absolute left-0 top-1 w-4 h-4 rounded-full border-2 bg-white dark:bg-gray-900",
                    event.severity === "critical" && "border-red-500",
                    event.severity === "high" && "border-orange-500",
                    event.severity === "medium" && "border-yellow-500",
                    event.severity === "low" && "border-green-500"
                  )}
                />
                <div className="flex items-start justify-between">
                  <div>
                    <p className="text-sm font-medium">{event.title}</p>
                    <p className="text-xs text-gray-500 dark:text-gray-400 mt-0.5">{event.description}</p>
                  </div>
                  <div className="text-right flex-shrink-0 ml-4">
                    <Badge 
                      variant="outline" 
                      className={cn(
                        "text-xs",
                        event.severity === "critical" && "border-red-500 text-red-500",
                        event.severity === "high" && "border-orange-500 text-orange-600 dark:text-orange-500",
                        event.severity === "medium" && "border-yellow-500 text-yellow-600 dark:text-yellow-500",
                        event.severity === "low" && "border-green-500 text-green-600 dark:text-green-500"
                      )}
                    >
                      {event.severity}
                    </Badge>
                    <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                      {event.timestamp && !isNaN(new Date(event.timestamp).getTime()) ? new Date(event.timestamp).toLocaleTimeString() : "—"}
                    </p>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

interface AttackVectorChartProps {
  data: { vector: string; count: number; change: number }[];
  title?: string;
}

export function AttackVectorChart({ data, title = "Top Attack Vectors" }: AttackVectorChartProps) {
  const maxCount = Math.max(...data.map(d => d.count));

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">{title}</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="space-y-3">
          {data.map((item, index) => (
            <div key={item.vector} className="space-y-1">
              <div className="flex items-center justify-between text-sm">
                <span className="text-gray-700 dark:text-gray-300">{item.vector}</span>
                <div className="flex items-center gap-2">
                  <span className="font-medium">{item.count}</span>
                  <span className={cn(
                    "text-xs",
                    item.change > 0 ? "text-red-500" : "text-green-500"
                  )}>
                    {item.change > 0 ? "+" : ""}{item.change}%
                  </span>
                </div>
              </div>
              <div className="h-2 bg-gray-100 dark:bg-gray-800 rounded-full overflow-hidden">
                <div 
                  className="h-full rounded-full transition-all duration-1000"
                  style={{ 
                    width: `${(item.count / maxCount) * 100}%`,
                    background: `linear-gradient(90deg, ${CHART_COLORS[index % CHART_COLORS.length]}, ${CHART_COLORS[(index + 1) % CHART_COLORS.length]})`
                  }}
                />
              </div>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

// Deterministic pseudo-random for stable chart rendering (no flicker on re-render)
function stableRand(seed: number): number {
  const x = Math.sin(seed + 1) * 10000;
  return x - Math.floor(x);
}

export function generateHeatmapData() {
  const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
  const data: { hour: number; day: string; value: number }[] = [];

  days.forEach((day, di) => {
    for (let hour = 0; hour < 24; hour++) {
      const baseValue = day === "Sat" || day === "Sun" ? 5 : 15;
      const hourModifier = hour >= 9 && hour <= 17 ? 2 : 0.5;
      const r = stableRand(di * 24 + hour);
      data.push({ day, hour, value: Math.floor(baseValue * hourModifier * r * 4) });
    }
  });

  return data;
}

export function generateTrendData(days: number = 14) {
  const data = [];
  const now = new Date();

  for (let i = days - 1; i >= 0; i--) {
    const date = new Date(now);
    date.setDate(date.getDate() - i);
    const seed = i * 3;
    data.push({
      date: date.toLocaleDateString("en-US", { month: "short", day: "numeric" }),
      threats:  Math.floor(stableRand(seed)     * 50) + 20,
      resolved: Math.floor(stableRand(seed + 1) * 40) + 15,
      pending:  Math.floor(stableRand(seed + 2) * 20) + 5
    });
  }

  return data;
}

export function generateSparklineData(points: number = 12) {
  return Array.from({ length: points }, (_, i) => Math.floor(stableRand(i) * 100));
}

interface SeverityTrendProps {
  data: { date: string; critical: number; high: number; medium: number; low: number }[];
  title?: string;
  height?: number;
}

export function SeverityTrendChart({ data, title = "Severity Trends", height = 300 }: SeverityTrendProps) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base flex items-center justify-between">
          {title}
          <div className="flex gap-3 text-xs flex-wrap">
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-full bg-red-500" />
              Critical
            </span>
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-full bg-orange-500" />
              High
            </span>
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-full bg-yellow-500" />
              Medium
            </span>
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-full bg-green-500" />
              Low
            </span>
          </div>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <ResponsiveContainer width="100%" height={height}>
          <AreaChart data={data} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
            <defs>
              <linearGradient id="colorCritical" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#ef4444" stopOpacity={0.4}/>
                <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
              </linearGradient>
              <linearGradient id="colorHigh" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#f97316" stopOpacity={0.4}/>
                <stop offset="95%" stopColor="#f97316" stopOpacity={0}/>
              </linearGradient>
              <linearGradient id="colorMedium" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#eab308" stopOpacity={0.4}/>
                <stop offset="95%" stopColor="#eab308" stopOpacity={0}/>
              </linearGradient>
              <linearGradient id="colorLow" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#22c55e" stopOpacity={0.4}/>
                <stop offset="95%" stopColor="#22c55e" stopOpacity={0}/>
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#374151" opacity={0.3} />
            <XAxis 
              dataKey="date" 
              stroke="#9ca3af" 
              fontSize={11} 
              tickLine={false}
              axisLine={{ stroke: '#374151' }}
            />
            <YAxis 
              stroke="#9ca3af" 
              fontSize={11} 
              tickLine={false}
              axisLine={{ stroke: '#374151' }}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: '#1f2937',
                border: '1px solid #374151',
                borderRadius: '8px',
                fontSize: '12px'
              }}
            />
            <Area type="monotone" dataKey="critical" stackId="1" stroke="#ef4444" fill="url(#colorCritical)" isAnimationActive={false} />
            <Area type="monotone" dataKey="high" stackId="1" stroke="#f97316" fill="url(#colorHigh)" isAnimationActive={false} />
            <Area type="monotone" dataKey="medium" stackId="1" stroke="#eab308" fill="url(#colorMedium)" isAnimationActive={false} />
            <Area type="monotone" dataKey="low" stackId="1" stroke="#22c55e" fill="url(#colorLow)" isAnimationActive={false} />
          </AreaChart>
        </ResponsiveContainer>
      </CardContent>
    </Card>
  );
}

interface GeoDistributionProps {
  data: { country: string; attacks: number; blocked: number }[];
  title?: string;
}

export function GeoDistributionChart({ data, title = "Geographic Threat Distribution" }: GeoDistributionProps) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">{title}</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="space-y-3">
          {data.slice(0, 8).map((item, idx) => {
            const total = item.attacks + item.blocked;
            const attackPercent = total > 0 ? (item.attacks / total) * 100 : 0;
            return (
              <div key={idx} className="space-y-1">
                <div className="flex justify-between text-sm">
                  <span className="text-gray-700 dark:text-gray-300 font-medium">{item.country}</span>
                  <span className="text-gray-500 dark:text-gray-400">{item.attacks + item.blocked} events</span>
                </div>
                <div className="h-2 bg-gray-700 rounded-full overflow-hidden flex">
                  <div 
                    className="bg-red-500 h-full transition-all duration-500"
                    style={{ width: `${attackPercent}%` }}
                  />
                  <div 
                    className="bg-green-500 h-full transition-all duration-500"
                    style={{ width: `${100 - attackPercent}%` }}
                  />
                </div>
              </div>
            );
          })}
          <div className="flex justify-center gap-6 text-xs text-gray-500 dark:text-gray-400 mt-4">
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-full bg-red-500" />
              Active Attacks
            </span>
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 rounded-full bg-green-500" />
              Blocked
            </span>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

interface RealTimeMetricProps {
  label: string;
  value: number;
  previousValue?: number;
  format?: "number" | "percent" | "currency";
  trend?: "up" | "down" | "neutral";
  sparklineData?: number[];
  icon?: React.ReactNode;
  colorScheme?: "default" | "success" | "warning" | "danger";
}

export function RealTimeMetric({ 
  label, 
  value, 
  previousValue,
  format = "number",
  trend,
  sparklineData,
  icon,
  colorScheme = "default"
}: RealTimeMetricProps) {
  const formatValue = (val: number) => {
    switch (format) {
      case "percent": return `${val.toFixed(1)}%`;
      case "currency": return `$${val.toLocaleString()}`;
      default: return val.toLocaleString();
    }
  };

  const percentChange = previousValue 
    ? ((value - previousValue) / previousValue * 100).toFixed(1)
    : null;

  const colorClasses = {
    default: "text-blue-400",
    success: "text-green-400",
    warning: "text-yellow-400",
    danger: "text-red-400"
  };

  const bgClasses = {
    default: "bg-blue-500/10",
    success: "bg-green-500/10",
    warning: "bg-yellow-500/10",
    danger: "bg-red-500/10"
  };

  return (
    <Card className={cn("border-gray-700", bgClasses[colorScheme])}>
      <CardContent className="p-4">
        <div className="flex items-start justify-between">
          <div className="space-y-1">
            <p className="text-xs text-gray-400">{label}</p>
            <p className={cn("text-2xl font-bold", colorClasses[colorScheme])}>
              {formatValue(value)}
            </p>
            {percentChange && (
              <p className={cn(
                "text-xs flex items-center gap-1",
                Number(percentChange) > 0 ? "text-green-400" : Number(percentChange) < 0 ? "text-red-400" : "text-gray-400"
              )}>
                {Number(percentChange) > 0 ? "+" : ""}{percentChange}%
                <span className="text-gray-500 dark:text-gray-400">vs previous</span>
              </p>
            )}
          </div>
          {icon && (
            <div className={cn("p-2 rounded-lg", bgClasses[colorScheme])}>
              {icon}
            </div>
          )}
        </div>
        {sparklineData && sparklineData.length > 0 && (
          <div className="mt-3">
            <Sparkline data={sparklineData} height={35} trend={trend} />
          </div>
        )}
      </CardContent>
    </Card>
  );
}

interface ProtocolDistributionProps {
  data: { protocol: string; value: number; color: string }[];
  title?: string;
}

export function ProtocolDistributionChart({ data, title = "Protocol Distribution" }: ProtocolDistributionProps) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">{title}</CardTitle>
      </CardHeader>
      <CardContent>
        <ResponsiveContainer width="100%" height={200}>
          <PieChart>
            <Pie
              data={data}
              cx="50%"
              cy="50%"
              innerRadius={50}
              outerRadius={80}
              paddingAngle={2}
              dataKey="value"
              nameKey="protocol"
              isAnimationActive={false}
            >
              {data.map((entry, index) => (
                <Cell key={`cell-${index}`} fill={entry.color || CHART_COLORS[index % CHART_COLORS.length]} />
              ))}
            </Pie>
            <Tooltip
              contentStyle={{
                backgroundColor: '#1f2937',
                border: '1px solid #374151',
                borderRadius: '8px',
                fontSize: '12px'
              }}
            />
            <Legend 
              wrapperStyle={{ fontSize: '11px' }}
              formatter={(value) => <span className="text-gray-300">{value}</span>}
            />
          </PieChart>
        </ResponsiveContainer>
      </CardContent>
    </Card>
  );
}
