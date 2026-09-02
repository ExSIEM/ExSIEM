/**
 * The one chart-color surface — every chart reads series and severity colors
 * from here, and here reads them from the CSS tokens in index.css.
 *
 * Before this module, seven files each declared their own hex palette
 * (EnhancedCharts, DashboardWidget, fleet/supply-chain/operations/billing/
 * community pages), which orphaned the --chart-* and --sev-* tokens for data
 * encoding: recoloring the app from index.css recolored everything EXCEPT the
 * charts. `hsl(var(--x))` strings work as recharts fill/stroke (the same
 * mechanism shadcn's ui/chart.tsx uses), so these values follow the active
 * theme live — including the dark/light chart sets, which differ on purpose.
 *
 * tests/ui-theme-foundation.test.ts pins that the chart files import this
 * module and carry no local hex palettes.
 */

/** Ten categorical series colors, theme-aware. Index with chartColor(i). */
export const CHART_SERIES: readonly string[] = [
  "hsl(var(--chart-1))",
  "hsl(var(--chart-2))",
  "hsl(var(--chart-3))",
  "hsl(var(--chart-4))",
  "hsl(var(--chart-5))",
  "hsl(var(--chart-6))",
  "hsl(var(--chart-7))",
  "hsl(var(--chart-8))",
  "hsl(var(--chart-9))",
  "hsl(var(--chart-10))",
];

/** Series color for an arbitrary index (wraps past the palette length). */
export const chartColor = (i: number): string =>
  CHART_SERIES[((i % CHART_SERIES.length) + CHART_SERIES.length) % CHART_SERIES.length];

/**
 * Severity → color, from the --sev-* tokens. Vendor spellings vary
 * (`informational` vs `info`) — normalize with severityColor(), not by adding
 * alias keys here.
 */
export const SEVERITY_COLORS: Record<string, string> = {
  critical: "hsl(var(--sev-critical))",
  high: "hsl(var(--sev-high))",
  medium: "hsl(var(--sev-medium))",
  low: "hsl(var(--sev-low))",
  info: "hsl(var(--sev-info))",
};

/** Severity color with spelling normalization; falls back to info. */
export function severityColor(severity: string | null | undefined): string {
  const s = (severity ?? "").toLowerCase();
  if (s.startsWith("crit")) return SEVERITY_COLORS.critical;
  if (s === "high" || s === "error") return SEVERITY_COLORS.high;
  if (s.startsWith("med") || s === "warn" || s === "warning") return SEVERITY_COLORS.medium;
  if (s === "low") return SEVERITY_COLORS.low;
  return SEVERITY_COLORS.info;
}

/** Shared recharts CartesianGrid props for a consistent faint grid. */
export const GRID_PROPS = {
  strokeDasharray: "3 3",
  stroke: "hsl(var(--border))",
  vertical: false,
} as const;

/** Shared recharts axis props — quiet ticks, no axis/tick lines. */
export const AXIS_PROPS = {
  tickLine: false,
  axisLine: false,
  tick: { fontSize: 11 },
} as const;

/**
 * Resolve a CSS custom property to its literal value at call time, for the
 * rare consumer that cannot take an hsl(var()) string (canvas, react-flow
 * edge colors). Returns "" outside a browser.
 */
export function resolveToken(name: string): string {
  if (typeof document === "undefined") return "";
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
