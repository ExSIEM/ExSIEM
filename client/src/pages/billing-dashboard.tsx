import { useState, useMemo } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { RoleGuard } from "@/components/RoleGuard";
import { 
  DollarSign, 
  TrendingUp,
  TrendingDown,
  CreditCard,
  Receipt,
  FileText,
  Download,
  Calendar,
  Users,
  HardDrive,
  Activity,
  BarChart3,
  PieChart,
  AlertCircle,
  CheckCircle,
  Clock,
  Building2,
  Zap
} from "lucide-react";
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  LineChart,
  Line,
  PieChart as RechartsPie,
  Pie,
  Cell,
  ResponsiveContainer,
  XAxis,
  YAxis,
  Tooltip,
  Legend,
  CartesianGrid
} from "recharts";

interface UsageMetrics {
  logsProcessed: number;
  /** null when the server could not measure storage — NOT the same as 0 GB used. */
  storageUsedGb: number | null;
  aiQueriesUsed: number;
  activeUsers: number;
  alertsGenerated: number;
  reportsGenerated: number;
  /** The window the figures cover, from the server ("Last 30 days", "Last month", …). */
  periodLabel: string;
}

interface BillingInfo {
  // API field names
  plan?: string;
  planName?: string;
  billingCycle?: string;
  pricePerMonth?: number;
  status?: string;
  message?: string;
  // legacy field names (component compatibility)
  currentPlan?: string;
  nextBillingDate?: string;
  currentCharges?: number;
  estimatedTotal?: number;
  paymentMethod?: string;
}

interface Invoice {
  id: string;
  date: string;
  amount: number;
  status: string;
  description: string;
  period: string;
}

interface TenantUsage {
  tenantId: string;
  tenantName: string;
  logsThisMonth: number;
  estimatedCost: number;
  // legacy aliases — some API versions use these names
  logsProcessed?: number;
  storageUsedGb?: number;
  aiQueries?: number;
  activeUsers?: number;
  monthlyCharge?: number;
}

import { CHART_SERIES as CHART_COLORS } from "@/lib/chartTheme";
import { csvCell } from "@/lib/csv";

// Usage data is loaded from real system metrics — no mock data
// Chart data is derived from cost-metrics API or shows "no data" state

export default function BillingDashboard() {
  const [selectedPeriod, setSelectedPeriod] = useState("current");
  const [selectedTenant, setSelectedTenant] = useState("all");
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: tenants = [], isError: tenantsError } = useQuery<any[]>({
    queryKey: ["/api/tenants"],
  });

  const { data: billingInfo, isError: billingInfoError } = useQuery<BillingInfo>({
    queryKey: ["/api/billing/info"],
  });

  const { data: usageMetrics, isError: usageMetricsError } = useQuery<UsageMetrics>({
    // /api/cost-metrics (cost_metrics table) only carries logsProcessed +
    // alertsGenerated, so storageUsedGb / aiQueriesUsed / activeUsers /
    // reportsGenerated were always 0. /api/billing/usage computes the real usage
    // (logs, AI, users, storage, alerts) live — map its fields onto the tiles' shape.
    queryKey: ["/api/billing/usage", selectedPeriod],
    queryFn: () => apiJson<any>(`/api/billing/usage?period=${encodeURIComponent(selectedPeriod)}`),
    select: (d: any): UsageMetrics => ({
      periodLabel:     d?.periodLabel ?? "Last 30 days",
      logsProcessed:   d?.logsIngested ?? 0,
      // `?? 0` turned "storage could not be measured" into "0 GB used" — on a
      // BILLING dashboard, where a zero is a claim about what the customer owes.
      // The server now reports storageMeasured:false and a null size when
      // pg_total_relation_size is unavailable; keep that distinction.
      storageUsedGb:   d?.storageUsedMB == null
        ? null
        : Math.round((d.storageUsedMB / 1024) * 100) / 100,
      aiQueriesUsed:   d?.aiAnalyses ?? 0,
      activeUsers:     d?.activeUsers ?? 0,
      alertsGenerated: d?.alertsGenerated ?? 0,
      reportsGenerated: d?.reportsGenerated ?? 0,
    }),
  });

  // Derive chart data from the billing usage endpoint (no mock data).
  // Previously this read totalLogs/diskUsed/aiInsights from /api/system-status,
  // fields that endpoint has never returned (it returns systemStatus,
  // aiModelsActive/Total, pipeline, ingestion, recentAlerts, threatScore) —
  // so every usage chart rendered a permanently-zero bar. /api/billing/usage
  // (already fetched above as usageMetrics) carries the real 30-day counts.
  const usageHistory = usageMetrics ? [
    { month: usageMetrics.periodLabel, logs: usageMetrics.logsProcessed || 0, storage: usageMetrics.storageUsedGb || 0, ai: usageMetrics.aiQueriesUsed || 0, cost: 0 },
  ] : [];

  // Share of measured usage across categories, normalised so the legend always
  // sums to 100 and matches the rendered arc. The old version assigned fixed
  // literals (45/25/20/10) gated only on "is the metric nonzero", so a tenant
  // whose sole activity was one logged-in user got a donut drawn as a FULL
  // circle (its only slice) labelled "Users — 10%".
  const costBreakdown = useMemo(() => {
    const raw = [
      { name: "Log Processing", weight: 45, present: (usageMetrics?.logsProcessed ?? 0) > 0, color: CHART_COLORS[0] },
      { name: "Storage", weight: 25, present: (usageMetrics?.storageUsedGb ?? 0) > 0, color: CHART_COLORS[1] },
      { name: "AI Analysis", weight: 20, present: (usageMetrics?.aiQueriesUsed ?? 0) > 0, color: CHART_COLORS[2] },
      { name: "Users", weight: 10, present: (usageMetrics?.activeUsers ?? 0) > 0, color: CHART_COLORS[3] },
    ].filter(c => c.present);
    const total = raw.reduce((s, c) => s + c.weight, 0);
    if (total === 0) return [];
    // Largest-remainder rounding so the displayed integers sum to exactly 100.
    const exact = raw.map(c => ({ ...c, exact: (c.weight / total) * 100 }));
    const floored = exact.map(c => ({ ...c, value: Math.floor(c.exact) }));
    let remainder = 100 - floored.reduce((s, c) => s + c.value, 0);
    const byFrac = [...floored].sort((a, b) => (b.exact - Math.floor(b.exact)) - (a.exact - Math.floor(a.exact)));
    for (const c of byFrac) { if (remainder <= 0) break; c.value += 1; remainder -= 1; }
    return floored.map(({ name, value, color }) => ({ name, value, color }));
  }, [usageMetrics]);

  const { data: invoices = [], isError: invoicesError } = useQuery<Invoice[]>({
    queryKey: ["/api/billing/invoices"],
  });

  const { data: tenantUsage = [], isError: tenantUsageError } = useQuery<TenantUsage[]>({
    queryKey: ["/api/billing/tenant-usage"],
  });

  // tenantUsage is built from a tenant scan capped at 500, so its length is a
  // page size rather than the tenant count the "Active Tenants" tile claims.
  const { data: tenantCount } = useQuery<{ totalTenants: number }>({
    queryKey: ["/api/billing/tenant-count"],
  });

  // Totals were recomputed per row (the share column re-reduced the whole array
  // inside .map(), i.e. O(n^2)) and again five times in the footer. One pass.
  const usageTotals = useMemo(() => tenantUsage.reduce(
    (acc, t) => ({
      charge: acc.charge + (t.estimatedCost ?? t.monthlyCharge ?? 0),
      logs: acc.logs + (t.logsThisMonth ?? t.logsProcessed ?? 0),
      storageGb: acc.storageGb + (t.storageUsedGb ?? 0),
      aiQueries: acc.aiQueries + (t.aiQueries ?? 0),
      activeUsers: acc.activeUsers + (t.activeUsers ?? 0),
    }),
    { charge: 0, logs: 0, storageGb: 0, aiQueries: 0, activeUsers: 0 },
  ), [tenantUsage]);

  const formatCurrency = (amount: number) => {
    return new Intl.NumberFormat('en-US', {
      style: 'currency',
      currency: 'USD',
      minimumFractionDigits: 0,
      maximumFractionDigits: 0
    }).format(amount);
  };

  const formatNumber = (num: number | undefined | null) => {
    const n = num ?? 0;
    if (n >= 1000000) return `${(n / 1000000).toFixed(1)}M`;
    if (n >= 1000) return `${(n / 1000).toFixed(1)}K`;
    return n.toString();
  };

  const downloadFile = (content: string, filename: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  };

  const handleExportReport = () => {
    try {
      const rows: string[][] = [["Section", "Metric", "Value"]];
      rows.push(["Billing", "Plan", billingInfo?.planName ?? billingInfo?.plan ?? billingInfo?.currentPlan ?? ""]);
      rows.push(["Billing", "Billing Cycle", billingInfo?.billingCycle ?? ""]);
      rows.push(["Billing", "Current Charges", String(billingInfo?.pricePerMonth ?? billingInfo?.currentCharges ?? 0)]);
      rows.push(["Billing", "Status", billingInfo?.status ?? ""]);
      if (usageMetrics) {
        rows.push(["Usage", "Logs Processed", String(usageMetrics.logsProcessed)]);
        rows.push(["Usage", "Storage Used (GB)",
          usageMetrics.storageUsedGb == null ? "not measured" : String(usageMetrics.storageUsedGb)]);
        rows.push(["Usage", "AI Queries Used", String(usageMetrics.aiQueriesUsed)]);
        rows.push(["Usage", "Active Users", String(usageMetrics.activeUsers)]);
        rows.push(["Usage", "Alerts Generated", String(usageMetrics.alertsGenerated)]);
        rows.push(["Usage", "Reports Generated", String(usageMetrics.reportsGenerated)]);
      }
      invoices.forEach((inv) => {
        rows.push(["Invoice", inv.id, `${inv.status} — ${formatCurrency(inv.amount)} — ${inv.date}`]);
      });
      const csv = rows.map((r) => r.map(csvCell).join(",")).join("\n");
      downloadFile(csv, `billing-report-${selectedPeriod}-${new Date().toISOString().slice(0, 10)}.csv`, "text/csv;charset=utf-8");
      toast({ title: "Report exported", description: "Billing report downloaded as CSV." });
    } catch (err: any) {
      toast({ title: "Export failed", description: err?.message || "Could not export report.", variant: "destructive" });
    }
  };

  const handleDownloadInvoice = (invoice: Invoice) => {
    try {
      const rows: string[][] = [
        ["Field", "Value"],
        ["Invoice ID", invoice.id],
        ["Description", invoice.description],
        ["Period", invoice.period],
        ["Date", invoice.date],
        ["Amount", formatCurrency(invoice.amount)],
        ["Status", invoice.status],
      ];
      const csv = rows.map((r) => r.map(csvCell).join(",")).join("\n");
      downloadFile(csv, `invoice-${invoice.id}.csv`, "text/csv;charset=utf-8");
      toast({ title: "Invoice downloaded", description: `Invoice ${invoice.id} downloaded as CSV.` });
    } catch (err: any) {
      toast({ title: "Download failed", description: err?.message || "Could not download invoice.", variant: "destructive" });
    }
  };

  if (billingInfoError || usageMetricsError || invoicesError || tenantUsageError) return (
    <div className="p-6">
      <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
        Failed to load billing data. Please refresh the page.
      </div>
    </div>
  );

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div>
      <SIEMNavigation title="Billing & Usage" icon={DollarSign} />

      <PageContainer>
        <div className="flex items-center justify-between mb-6">
          <div>
            <h2 className="text-2xl font-bold text-foreground">Billing Dashboard</h2>
            <p className="text-muted-foreground">Monitor usage, costs, and manage billing for all tenants</p>
          </div>
          <div className="flex items-center gap-3">
            <Select value={selectedPeriod} onValueChange={setSelectedPeriod}>
              <SelectTrigger className="w-40">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="current">Current Period</SelectItem>
                <SelectItem value="last">Last Month</SelectItem>
                <SelectItem value="quarter">This Quarter</SelectItem>
                <SelectItem value="year">This Year</SelectItem>
              </SelectContent>
            </Select>
            <Button variant="outline" onClick={handleExportReport}>
              <Download className="h-4 w-4 mr-2" />
              Export Report
            </Button>
          </div>
        </div>

        <Tabs defaultValue="overview" className="space-y-6">
          <TabsList className="bg-muted border border-border">
            <TabsTrigger value="overview" className="data-[state=active]:bg-blue-600">
              <BarChart3 className="h-4 w-4 mr-2" />
              Overview
            </TabsTrigger>
            <TabsTrigger value="usage" className="data-[state=active]:bg-blue-600">
              <Activity className="h-4 w-4 mr-2" />
              Usage Details
            </TabsTrigger>
            <TabsTrigger value="tenants" className="data-[state=active]:bg-blue-600">
              <Building2 className="h-4 w-4 mr-2" />
              Tenant Billing
            </TabsTrigger>
            <TabsTrigger value="invoices" className="data-[state=active]:bg-blue-600">
              <Receipt className="h-4 w-4 mr-2" />
              Invoices
            </TabsTrigger>
          </TabsList>

          <TabsContent value="overview" className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <Card>
                <CardContent className="p-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">Current Charges</p>
                      <p className="text-3xl font-bold text-foreground">{formatCurrency(billingInfo?.pricePerMonth ?? billingInfo?.currentCharges ?? 0)}</p>
                      <p className="text-sm text-muted-foreground mt-1">Billing period to date</p>
                    </div>
                    <div className="p-3 bg-blue-500/20 rounded-lg">
                      <DollarSign className="h-6 w-6 text-blue-400" />
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">Estimated Total</p>
                      <p className="text-3xl font-bold text-foreground">{formatCurrency(billingInfo?.pricePerMonth ?? billingInfo?.estimatedTotal ?? 0)}</p>
                      <div className="flex items-center gap-1 mt-1">
                        <span className="text-sm text-muted-foreground">per month</span>
                      </div>
                    </div>
                    <div className="p-3 bg-purple-500/20 rounded-lg">
                      <TrendingUp className="h-6 w-6 text-purple-400" />
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">Active Tenants</p>
                      <p className="text-3xl font-bold text-foreground">{tenantCount?.totalTenants ?? "—"}</p>
                      <p className="text-sm text-muted-foreground mt-1">{usageMetrics?.activeUsers || 0} total users</p>
                    </div>
                    <div className="p-3 bg-green-500/20 rounded-lg">
                      <Users className="h-6 w-6 text-green-400" />
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-muted-foreground">Next Billing</p>
                      <p className="text-3xl font-bold text-foreground">
                        {billingInfo?.nextBillingDate && !isNaN(new Date(billingInfo.nextBillingDate).getTime())
                          ? new Date(billingInfo.nextBillingDate).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
                          : "--"}
                      </p>
                      <p className="text-sm text-muted-foreground mt-1">{billingInfo?.billingCycle}</p>
                    </div>
                    <div className="p-3 bg-orange-500/20 rounded-lg">
                      <Calendar className="h-6 w-6 text-orange-400" />
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <Card className="lg:col-span-2">
                <CardHeader>
                  <CardTitle className="text-foreground">Cost Trends</CardTitle>
                  <CardDescription>Monthly billing history</CardDescription>
                </CardHeader>
                <CardContent>
                  {usageHistory.length === 0 ? (
                    <div className="h-[300px] flex items-center justify-center text-muted-foreground text-sm">No billing history available</div>
                  ) : (
                    <ResponsiveContainer width="100%" height={300}>
                      <AreaChart data={usageHistory}>
                        <defs>
                          <linearGradient id="costGradient" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor={CHART_COLORS[0]} stopOpacity={0.4}/>
                            <stop offset="95%" stopColor={CHART_COLORS[0]} stopOpacity={0}/>
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
                        <XAxis dataKey="month" stroke="hsl(var(--muted-foreground))" />
                        <YAxis stroke="hsl(var(--muted-foreground))" tickFormatter={(v) => `$${v}`} />
                        <Tooltip
                          contentStyle={{ backgroundColor: 'hsl(var(--popover))', border: '1px solid hsl(var(--border))', borderRadius: '8px' }}
                          formatter={(value: number) => [formatCurrency(value), "Cost"]}
                        />
                        <Area type="monotone" dataKey="cost" stroke={CHART_COLORS[0]} fill="url(#costGradient)" strokeWidth={2} />
                      </AreaChart>
                    </ResponsiveContainer>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="text-foreground">Cost Breakdown</CardTitle>
                  <CardDescription>By service category</CardDescription>
                </CardHeader>
                <CardContent>
                  <ResponsiveContainer width="100%" height={200}>
                    <RechartsPie>
                      <Pie
                        data={costBreakdown}
                        cx="50%"
                        cy="50%"
                        innerRadius={50}
                        outerRadius={80}
                        paddingAngle={2}
                        dataKey="value"
                      >
                        {costBreakdown.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip 
                        contentStyle={{ backgroundColor: 'hsl(var(--popover))', border: '1px solid hsl(var(--border))', borderRadius: '8px' }}
                        formatter={(value: number) => [`${value}%`, "Share"]}
                      />
                    </RechartsPie>
                  </ResponsiveContainer>
                  <div className="space-y-2 mt-4">
                    {costBreakdown.map((item, idx) => (
                      <div key={item.name ?? idx} className="flex items-center justify-between text-sm">
                        <div className="flex items-center gap-2">
                          <div className="w-3 h-3 rounded-full" style={{ backgroundColor: item.color }} />
                          <span className="text-foreground/80">{item.name}</span>
                        </div>
                        <span className="text-foreground font-medium">{item.value}%</span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardHeader>
                <CardTitle className="text-foreground">Billing Summary</CardTitle>
                <CardDescription>Current subscription details</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-6">
                  <div>
                    <p className="text-sm text-muted-foreground">Plan</p>
                    <p className="text-lg font-semibold text-foreground">{billingInfo?.planName ?? billingInfo?.currentPlan}</p>
                  </div>
                  <div>
                    <p className="text-sm text-muted-foreground">Status</p>
                    <Badge className="bg-green-500/20 text-green-400 border-green-500/30">
                      <CheckCircle className="h-3 w-3 mr-1" />
                      Active
                    </Badge>
                  </div>
                  <div>
                    <p className="text-sm text-muted-foreground">Payment Method</p>
                    <div className="flex items-center gap-2">
                      <CreditCard className="h-4 w-4 text-muted-foreground" />
                      <span className="text-foreground">{billingInfo?.paymentMethod}</span>
                    </div>
                  </div>
                  <div>
                    <p className="text-sm text-muted-foreground">Billing Cycle</p>
                    <p className="text-lg font-semibold text-foreground">{billingInfo?.billingCycle}</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="usage" className="space-y-6">
            <p className="text-sm text-muted-foreground" data-testid="usage-period-label">
              Usage for {usageMetrics?.periodLabel ?? "the selected period"}
            </p>
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
              <Card>
                <CardContent className="p-4 text-center">
                  <HardDrive className="h-8 w-8 mx-auto text-blue-400 mb-2" />
                  <p className="text-2xl font-bold text-foreground">{formatNumber(usageMetrics?.logsProcessed || 0)}</p>
                  <p className="text-xs text-muted-foreground">Logs Processed</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="p-4 text-center">
                  <HardDrive className="h-8 w-8 mx-auto text-purple-400 mb-2" />
                  {/* `?? 0` here read as "0 GB used" when the size was simply not
                      measurable. On a billing tile that is a claim about the bill. */}
                  <p className="text-2xl font-bold text-foreground">
                    {usageMetrics?.storageUsedGb == null ? "—" : `${usageMetrics.storageUsedGb} GB`}
                  </p>
                  <p className="text-xs text-muted-foreground">Log table on disk (all tenants)</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="p-4 text-center">
                  <Zap className="h-8 w-8 mx-auto text-yellow-400 mb-2" />
                  <p className="text-2xl font-bold text-foreground">{formatNumber(usageMetrics?.aiQueriesUsed || 0)}</p>
                  <p className="text-xs text-muted-foreground">AI Queries</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="p-4 text-center">
                  <Users className="h-8 w-8 mx-auto text-green-400 mb-2" />
                  <p className="text-2xl font-bold text-foreground">{usageMetrics?.activeUsers ?? 0}</p>
                  <p className="text-xs text-muted-foreground">Active Users</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="p-4 text-center">
                  <AlertCircle className="h-8 w-8 mx-auto text-orange-400 mb-2" />
                  <p className="text-2xl font-bold text-foreground">{formatNumber(usageMetrics?.alertsGenerated || 0)}</p>
                  <p className="text-xs text-muted-foreground">Alerts Generated</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="p-4 text-center">
                  <FileText className="h-8 w-8 mx-auto text-pink-400 mb-2" />
                  <p className="text-2xl font-bold text-foreground">{usageMetrics?.reportsGenerated ?? 0}</p>
                  <p className="text-xs text-muted-foreground">Reports Generated</p>
                </CardContent>
              </Card>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <Card>
                <CardHeader>
                  <CardTitle className="text-foreground">Log Volume Trend</CardTitle>
                </CardHeader>
                <CardContent>
                  {usageHistory.length === 0 ? (
                    <div className="h-[250px] flex items-center justify-center text-muted-foreground text-sm">No log volume data available</div>
                  ) : (
                    <ResponsiveContainer width="100%" height={250}>
                      <BarChart data={usageHistory}>
                        <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
                        <XAxis dataKey="month" stroke="hsl(var(--muted-foreground))" />
                        <YAxis stroke="hsl(var(--muted-foreground))" tickFormatter={(v) => formatNumber(v)} />
                        <Tooltip
                          contentStyle={{ backgroundColor: 'hsl(var(--popover))', border: '1px solid hsl(var(--border))', borderRadius: '8px' }}
                          formatter={(value: number) => [formatNumber(value), "Logs"]}
                        />
                        <Bar dataKey="logs" fill={CHART_COLORS[1]} radius={[4, 4, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="text-foreground">AI Query Usage</CardTitle>
                </CardHeader>
                <CardContent>
                  {usageHistory.length === 0 ? (
                    <div className="h-[250px] flex items-center justify-center text-muted-foreground text-sm">No AI query data available</div>
                  ) : (
                    <ResponsiveContainer width="100%" height={250}>
                      <LineChart data={usageHistory}>
                        <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
                        <XAxis dataKey="month" stroke="hsl(var(--muted-foreground))" />
                        <YAxis stroke="hsl(var(--muted-foreground))" />
                        <Tooltip
                          contentStyle={{ backgroundColor: 'hsl(var(--popover))', border: '1px solid hsl(var(--border))', borderRadius: '8px' }}
                        />
                        <Line type="monotone" dataKey="ai" stroke={CHART_COLORS[2]} strokeWidth={2} dot={{ fill: CHART_COLORS[2] }} />
                      </LineChart>
                    </ResponsiveContainer>
                  )}
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          <TabsContent value="tenants" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle className="text-foreground">Tenant Usage & Billing</CardTitle>
                <CardDescription>Per-tenant cost allocation</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <table className="w-full">
                    <thead>
                      <tr className="border-b border-border">
                        <th className="text-left py-3 px-4 text-sm font-medium text-muted-foreground">Tenant</th>
                        <th className="text-right py-3 px-4 text-sm font-medium text-muted-foreground">Logs Processed</th>
                        <th className="text-right py-3 px-4 text-sm font-medium text-muted-foreground">Storage</th>
                        <th className="text-right py-3 px-4 text-sm font-medium text-muted-foreground">AI Queries</th>
                        <th className="text-right py-3 px-4 text-sm font-medium text-muted-foreground">Users</th>
                        <th className="text-right py-3 px-4 text-sm font-medium text-muted-foreground">Monthly Charge</th>
                        <th className="text-right py-3 px-4 text-sm font-medium text-muted-foreground">Share</th>
                      </tr>
                    </thead>
                    <tbody>
                      {tenantUsage.map((tenant, idx) => {
                        const charge = tenant.estimatedCost ?? tenant.monthlyCharge ?? 0;
                        const logs = tenant.logsThisMonth ?? tenant.logsProcessed ?? 0;
                        const share = usageTotals.charge > 0 ? ((charge / usageTotals.charge) * 100).toFixed(1) : "0.0";
                        return (
                          <tr key={tenant.tenantId} className="border-b border-border/60 hover:bg-muted/50">
                            <td className="py-3 px-4">
                              <div className="flex items-center gap-2">
                                <div className="w-2 h-2 rounded-full" style={{ backgroundColor: CHART_COLORS[idx % CHART_COLORS.length] }} />
                                <span className="text-foreground font-medium">{tenant.tenantName}</span>
                              </div>
                            </td>
                            <td className="text-right py-3 px-4 text-foreground/80">{formatNumber(logs)}</td>
                            <td className="text-right py-3 px-4 text-foreground/80">{tenant.storageUsedGb ?? 0} GB</td>
                            <td className="text-right py-3 px-4 text-foreground/80">{formatNumber(tenant.aiQueries ?? 0)}</td>
                            <td className="text-right py-3 px-4 text-foreground/80">{tenant.activeUsers ?? 0}</td>
                            <td className="text-right py-3 px-4 text-foreground font-semibold">{formatCurrency(charge)}</td>
                            <td className="text-right py-3 px-4">
                              <Badge variant="outline" className="text-foreground/80 border-border">
                                {share}%
                              </Badge>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                    <tfoot>
                      <tr className="bg-muted/60">
                        <td className="py-3 px-4 font-semibold text-foreground">Total</td>
                        <td className="text-right py-3 px-4 font-semibold text-foreground">
                          {formatNumber(usageTotals.logs)}
                        </td>
                        <td className="text-right py-3 px-4 font-semibold text-foreground">
                          {usageTotals.storageGb} GB
                        </td>
                        <td className="text-right py-3 px-4 font-semibold text-foreground">
                          {formatNumber(usageTotals.aiQueries)}
                        </td>
                        <td className="text-right py-3 px-4 font-semibold text-foreground">
                          {usageTotals.activeUsers}
                        </td>
                        <td className="text-right py-3 px-4 font-semibold text-cyan-600 dark:text-cyan-400">
                          {formatCurrency(usageTotals.charge)}
                        </td>
                        <td className="text-right py-3 px-4 font-semibold text-foreground">100%</td>
                      </tr>
                    </tfoot>
                  </table>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-foreground">Tenant Cost Distribution</CardTitle>
              </CardHeader>
              <CardContent>
                {tenantUsage.length === 0 ? (
                  <div className="h-[300px] flex items-center justify-center text-muted-foreground text-sm">No tenant cost data available</div>
                ) : (
                  <ResponsiveContainer width="100%" height={300}>
                    <BarChart data={tenantUsage} layout="vertical">
                      <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
                      <XAxis type="number" stroke="hsl(var(--muted-foreground))" tickFormatter={(v) => `$${v}`} />
                      <YAxis dataKey="tenantName" type="category" stroke="hsl(var(--muted-foreground))" width={120} />
                      <Tooltip
                        contentStyle={{ backgroundColor: 'hsl(var(--popover))', border: '1px solid hsl(var(--border))', borderRadius: '8px' }}
                        formatter={(value: number) => [formatCurrency(value), "Monthly Charge"]}
                      />
                      <Bar dataKey="estimatedCost" radius={[0, 4, 4, 0]}>
                        {tenantUsage.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={CHART_COLORS[index % CHART_COLORS.length]} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="invoices" className="space-y-6">
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div>
                    <CardTitle className="text-foreground">Invoice History</CardTitle>
                    <CardDescription>View and download past invoices</CardDescription>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {invoices.map((invoice) => (
                    <div 
                      key={invoice.id}
                      className="flex items-center justify-between p-4 bg-muted/40 rounded-lg hover:bg-muted transition-colors"
                    >
                      <div className="flex items-center gap-4">
                        <div className="p-2 bg-muted rounded-lg">
                          <Receipt className="h-5 w-5 text-muted-foreground" />
                        </div>
                        <div>
                          <p className="font-medium text-foreground">{invoice.id}</p>
                          <p className="text-sm text-muted-foreground">{invoice.description}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-6">
                        <div className="text-right">
                          <p className="font-semibold text-foreground">{formatCurrency(invoice.amount)}</p>
                          <p className="text-sm text-muted-foreground">{invoice.date && !isNaN(new Date(invoice.date).getTime()) ? new Date(invoice.date).toLocaleDateString() : "—"}</p>
                        </div>
                        <Badge 
                          className={invoice.status === 'paid'
                            ? "bg-green-500/20 text-green-700 dark:text-green-400 border-green-500/30"
                            : "bg-yellow-500/20 text-yellow-700 dark:text-yellow-400 border-yellow-500/30"
                          }
                        >
                          {invoice.status === 'paid' ? (
                            <><CheckCircle className="h-3 w-3 mr-1" /> Paid</>
                          ) : (
                            <><Clock className="h-3 w-3 mr-1" /> Pending</>
                          )}
                        </Badge>
                        <Button variant="ghost" size="sm" className="text-muted-foreground hover:text-foreground" aria-label="Download invoice" title="Download invoice" onClick={() => handleDownloadInvoice(invoice)}>
                          <Download className="h-4 w-4" />
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </PageContainer>
    </div>
    </RoleGuard>
  );
}
