import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import { safeNumber } from "@/lib/safeDate";
import { apiRequest } from "@/lib/queryClient";
import {
  DollarSign,
  TrendingUp,
  Shield,
  Clock,
  AlertTriangle,
  CheckCircle,
  BarChart3,
  PieChart,
  Target,
  Zap
} from "lucide-react";

// The "99.9% faster" badges next to MTTD/MTTR used to be literal text rendered
// unconditionally, beside server values that defaulted to 5 and 15 minutes when
// nothing had been measured. A tenant with no activity was therefore shown as
// beating the industry average by three orders of magnitude. The comparison is
// now computed, and only from a measured value.
const INDUSTRY_MTTD_MINUTES = 197 * 24 * 60; // IBM Cost of a Data Breach 2024: 197 days
const INDUSTRY_MTTR_MINUTES = 69 * 24 * 60;  // IBM Cost of a Data Breach 2024: 69 days

function fasterThan(actualMinutes: number, industryMinutes: number): string {
  if (!(actualMinutes > 0) || actualMinutes >= industryMinutes) return "At or above industry average";
  const pct = (1 - actualMinutes / industryMinutes) * 100;
  return `${pct >= 99.95 ? "99.9" : pct.toFixed(1)}% faster`;
}

interface CostMetric {
  id?: string;
  periodStart: string;
  periodEnd: string;
  periodType: string;
  threatsBlocked: number;
  estimatedDamagePreventedUsd: number;
  malwareIncidentsBlocked: number;
  phishingAttacksBlocked: number;
  dataBreachesPreventedEstimate: number;
  automatedResponsesCount: number;
  manualHoursSaved: number;
  /** null when nothing in the period has a measurable time. */
  meanTimeToDetectMinutes: number | null;
  meanTimeToRespondMinutes: number | null;
  falsePositivesReduced: number;
  complianceAuditsSupported: number;
  complianceViolationsPrevented: number;
  estimatedFinesPrevented: number;
  logsProcessed: number;
  alertsGenerated: number;
  offensesInvestigated: number;
  incidentsResolved: number;
  platformCostUsd: number;
  staffTimeSavedUsd: number;
  grossValueDeliveredUsd?: number | null;
  totalRoiUsd: number | null;
  /** false when ROI_* conversions are unset — every dollar field is then null. */
  assumptionsConfigured?: boolean;
  assumptionsNote?: string;
  roiPercentage: number;
  dataSource?: string;
}

interface ThreatValueEstimate {
  id: string;
  threatCategory: string;
  displayName: string;
  averageCostUsd: number;
  minimumCostUsd: number;
  maximumCostUsd: number;
  recoveryTimeHours: number;
  dataSource: string;
}

const defaultThreatValues: ThreatValueEstimate[] = [
  { id: "1", threatCategory: "ransomware", displayName: "Ransomware Attack", averageCostUsd: 4620000, minimumCostUsd: 100000, maximumCostUsd: 20000000, recoveryTimeHours: 336, dataSource: "IBM Cost of Data Breach 2024" },
  { id: "2", threatCategory: "data_breach", displayName: "Data Breach", averageCostUsd: 4450000, minimumCostUsd: 500000, maximumCostUsd: 15000000, recoveryTimeHours: 720, dataSource: "IBM Cost of Data Breach 2024" },
  { id: "3", threatCategory: "phishing", displayName: "Phishing Attack", averageCostUsd: 14800, minimumCostUsd: 1000, maximumCostUsd: 100000, recoveryTimeHours: 24, dataSource: "Verizon DBIR 2024" },
  { id: "4", threatCategory: "malware", displayName: "Malware Infection", averageCostUsd: 25000, minimumCostUsd: 5000, maximumCostUsd: 150000, recoveryTimeHours: 48, dataSource: "Ponemon Institute" },
  { id: "5", threatCategory: "ddos", displayName: "DDoS Attack", averageCostUsd: 50000, minimumCostUsd: 10000, maximumCostUsd: 500000, recoveryTimeHours: 8, dataSource: "Neustar DDoS Report" },
  { id: "6", threatCategory: "insider_threat", displayName: "Insider Threat", averageCostUsd: 15380000, minimumCostUsd: 500000, maximumCostUsd: 50000000, recoveryTimeHours: 480, dataSource: "Ponemon Institute" },
];

export default function RoiDashboardPage({ embedded = false }: { embedded?: boolean }) {
  const [periodType, setPeriodType] = useState("monthly");

  const { data: calculatedMetrics, isLoading: metricsLoading, isError: metricsError } = useQuery<CostMetric>({
    queryKey: ["/api/calculated-roi-metrics", periodType],
    queryFn: async () => {
      // Tenant-aware: a raw fetch omits X-Selected-Tenant, so the ROI page showed
      // the DEFAULT tenant's metrics while the shell named the selected one.
      const res = await apiRequest(`/api/calculated-roi-metrics?periodType=${periodType}`, "GET");
      if (!res.ok) throw new Error("Failed to fetch metrics");
      return res.json();
    },
  });

  const { data: threatValuesData = defaultThreatValues } = useQuery<ThreatValueEstimate[]>({
    queryKey: ["/api/threat-value-estimates"],
  });
  const threatValues = Array.isArray(threatValuesData) ? threatValuesData : defaultThreatValues;

  const hasRealData = calculatedMetrics && calculatedMetrics.dataSource === "calculated_from_platform_data";
  
  const latestMetric = calculatedMetrics || {
    threatsBlocked: 0,
    estimatedDamagePreventedUsd: 0,
    malwareIncidentsBlocked: 0,
    phishingAttacksBlocked: 0,
    dataBreachesPreventedEstimate: 0,
    automatedResponsesCount: 0,
    manualHoursSaved: 0,
    meanTimeToDetectMinutes: null,
    meanTimeToRespondMinutes: null,
    falsePositivesReduced: 0,
    complianceAuditsSupported: 0,
    complianceViolationsPrevented: 0,
    estimatedFinesPrevented: 0,
    logsProcessed: 0,
    alertsGenerated: 0,
    offensesInvestigated: 0,
    incidentsResolved: 0,
    platformCostUsd: 0,
    staffTimeSavedUsd: 0,
    grossValueDeliveredUsd: 0,
    totalRoiUsd: 0,
    roiPercentage: 0,
    // Present so the empty-state object matches the API shape; `true` here means
    // the placeholder never triggers the "not configured" notice on its own.
    assumptionsConfigured: true as boolean,
    assumptionsNote: undefined as string | undefined,
  };

  // Guard every metric: a missing/NaN upstream value would otherwise print "$NaN".
  const formatCurrency = (raw: number | null | undefined) => {
    // null means the operator has not supplied the ROI conversion assumptions
    // (analyst rate, hours saved, platform cost). The server used to invent them,
    // so this could never be null; now it can be, and rendering it as "$0" would
    // read as a measured zero rather than "not calculated".
    if (raw === null || raw === undefined) return "—";
    const value = safeNumber(raw);
    if (value >= 1000000) return `$${(value / 1000000).toFixed(1)}M`;
    if (value >= 1000) return `$${(value / 1000).toFixed(0)}K`;
    return `$${value.toFixed(0)}`;
  };

  const formatNumber = (raw: number) => {
    const value = safeNumber(raw);
    if (value >= 1000000) return `${(value / 1000000).toFixed(1)}M`;
    if (value >= 1000) return `${(value / 1000).toFixed(1)}K`;
    return value.toString();
  };

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        <EmbeddableHeader embedded={embedded} 
          title="ROI Dashboard" 
          icon={DollarSign}
          backTo="/"
        />

        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
          <div className="flex items-center justify-between mb-6">
            <div>
              {!embedded && <h2 className="text-2xl font-bold">Security ROI & Value Dashboard</h2>}
              <p className="text-muted-foreground">
                {hasRealData 
                  ? "Calculated from actual platform activity data"
                  : "Track the value delivered by your security operations"}
              </p>
            </div>
            <Select value={periodType} onValueChange={setPeriodType}>
              <SelectTrigger className="w-40">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="daily">Daily</SelectItem>
                <SelectItem value="weekly">Weekly</SelectItem>
                <SelectItem value="monthly">Monthly</SelectItem>
                <SelectItem value="quarterly">Quarterly</SelectItem>
                <SelectItem value="yearly">Yearly</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {metricsError && (
            <div className="flex items-center gap-2 py-4 text-red-600 dark:text-red-400">
              <AlertTriangle className="h-5 w-5" />
              <span className="text-sm">Failed to load ROI metrics.</span>
            </div>
          )}

          {metricsLoading && (
            <div className="flex items-center justify-center py-8">
              <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-500"></div>
              <span className="ml-3 text-muted-foreground">Calculating metrics...</span>
            </div>
          )}

          {!metricsLoading && latestMetric.threatsBlocked === 0 && latestMetric.alertsGenerated === 0 && (
            <Card className="mb-6 border-blue-200 bg-blue-50 dark:bg-blue-900/20 dark:border-blue-800">
              <CardContent className="p-6">
                <div className="flex items-center gap-3">
                  <BarChart3 className="h-8 w-8 text-blue-600" />
                  <div>
                    <h3 className="font-semibold text-blue-800 dark:text-blue-200">No Activity Data Yet</h3>
                    <p className="text-sm text-blue-600 dark:text-blue-300">
                      ROI metrics will be calculated automatically as you process offenses, alerts, and run automated playbooks.
                      Start by creating offenses and resolving security incidents to see your value metrics.
                    </p>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}

          {latestMetric && latestMetric.assumptionsConfigured === false && (
            // The dollar figures used to be generated from hardcoded constants
            // ($75/hr, 2h per response, $500/day, a per-category breach-cost
            // table) and shipped as "calculated_from_platform_data". They are now
            // only shown when the operator supplies the conversions, so explain
            // why the currency cards read "—".
            <Card className="mb-6 border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-900/20">
              <CardContent className="p-4 flex items-start gap-3">
                <BarChart3 className="h-5 w-5 text-amber-600 mt-0.5 shrink-0" />
                <div>
                  <h3 className="font-semibold text-amber-800 dark:text-amber-200 text-sm">
                    Dollar values not configured
                  </h3>
                  <p className="text-sm text-amber-700 dark:text-amber-300">
                    {latestMetric.assumptionsNote ??
                      "Set ROI_ANALYST_HOURLY_USD, ROI_HOURS_PER_RESPONSE, ROI_PLATFORM_COST_PER_DAY_USD and ROI_AVG_INCIDENT_COST_USD to enable monetary estimates."}
                    {" "}All counts and response times shown below are measured from your own platform data.
                  </p>
                </div>
              </CardContent>
            </Card>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
            <Card className="bg-gradient-to-br from-green-50 to-green-100 dark:from-green-900/20 dark:to-green-800/20 border-green-200 dark:border-green-800">
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-green-700 dark:text-green-300">Total Value Delivered</p>
                    <p className="text-3xl font-bold text-green-800 dark:text-green-200">
                      {/* Gross value delivered is never negative; fall back to a
                          floored net for older payloads without the gross field. */}
                      {formatCurrency(latestMetric.grossValueDeliveredUsd ?? (latestMetric.totalRoiUsd == null ? null : Math.max(0, latestMetric.totalRoiUsd)))}
                    </p>
                    <p className="text-sm text-green-600 dark:text-green-400 mt-1">
                      {/* No ROI without the dollar assumptions: "0% ROI" under a dash read as a measured zero. */}
                      {latestMetric.totalRoiUsd == null ? "ROI not calculated" : `${Math.max(0, latestMetric.roiPercentage)}% ROI`}
                    </p>
                  </div>
                  <DollarSign className="h-12 w-12 text-green-600 dark:text-green-400 opacity-80" />
                </div>
              </CardContent>
            </Card>

            <Card className="bg-gradient-to-br from-blue-50 to-blue-100 dark:from-blue-900/20 dark:to-blue-800/20 border-blue-200 dark:border-blue-800">
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-blue-700 dark:text-blue-300">Damage Prevented</p>
                    <p className="text-3xl font-bold text-blue-800 dark:text-blue-200">
                      {formatCurrency(latestMetric.estimatedDamagePreventedUsd)}
                    </p>
                    <p className="text-sm text-blue-600 dark:text-blue-400 mt-1">
                      {latestMetric.threatsBlocked} threats blocked
                    </p>
                  </div>
                  <Shield className="h-12 w-12 text-blue-600 dark:text-blue-400 opacity-80" />
                </div>
              </CardContent>
            </Card>

            <Card className="bg-gradient-to-br from-purple-50 to-purple-100 dark:from-purple-900/20 dark:to-purple-800/20 border-purple-200 dark:border-purple-800">
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-purple-700 dark:text-purple-300">Time Saved</p>
                    <p className="text-3xl font-bold text-purple-800 dark:text-purple-200">
                      {/* Hours saved come from ROI_HOURS_PER_RESPONSE; unset, this printed a bare "h". */}
                      {latestMetric.manualHoursSaved == null ? "—" : `${latestMetric.manualHoursSaved}h`}
                    </p>
                    <p className="text-sm text-purple-600 dark:text-purple-400 mt-1">
                      {formatCurrency(latestMetric.staffTimeSavedUsd)} staff costs
                    </p>
                  </div>
                  <Clock className="h-12 w-12 text-purple-600 dark:text-purple-400 opacity-80" />
                </div>
              </CardContent>
            </Card>

            <Card className="bg-gradient-to-br from-orange-50 to-orange-100 dark:from-orange-900/20 dark:to-orange-800/20 border-orange-200 dark:border-orange-800">
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-orange-700 dark:text-orange-300">Compliance Value</p>
                    <p className="text-3xl font-bold text-orange-800 dark:text-orange-200">
                      {formatCurrency(latestMetric.estimatedFinesPrevented)}
                    </p>
                    <p className="text-sm text-orange-600 dark:text-orange-400 mt-1">
                      {latestMetric.complianceViolationsPrevented} violations prevented
                    </p>
                  </div>
                  <Target className="h-12 w-12 text-orange-600 dark:text-orange-400 opacity-80" />
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Shield className="h-5 w-5" />
                  Threat Prevention Summary
                </CardTitle>
                <CardDescription>Breakdown of blocked threats by category</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="flex items-center justify-between p-3 bg-red-50 dark:bg-red-900/20 rounded-lg">
                    <div className="flex items-center gap-3">
                      <AlertTriangle className="h-5 w-5 text-red-600" />
                      <div>
                        {/* Counts only. Each of these three rows also printed "~$N saved":
                            the count times $25,000, $14,800 and $4,450,000 — literals in
                            this file, shown even when no dollar assumption is configured. */}
                        <p className="font-medium">Malware Incidents Blocked</p>
                        <p className="text-sm text-muted-foreground">Including ransomware, trojans, worms</p>
                      </div>
                    </div>
                    <div className="text-right">
                      <p className="text-2xl font-bold text-red-600">{latestMetric.malwareIncidentsBlocked}</p>
                    </div>
                  </div>

                  <div className="flex items-center justify-between p-3 bg-orange-50 dark:bg-orange-900/20 rounded-lg">
                    <div className="flex items-center gap-3">
                      <AlertTriangle className="h-5 w-5 text-orange-600" />
                      <div>
                        <p className="font-medium">Phishing Attacks Blocked</p>
                        <p className="text-sm text-muted-foreground">Email and web-based phishing</p>
                      </div>
                    </div>
                    <div className="text-right">
                      <p className="text-2xl font-bold text-orange-600">{latestMetric.phishingAttacksBlocked}</p>
                    </div>
                  </div>

                  <div className="flex items-center justify-between p-3 bg-purple-50 dark:bg-purple-900/20 rounded-lg">
                    <div className="flex items-center gap-3">
                      <Shield className="h-5 w-5 text-purple-600" />
                      <div>
                        <p className="font-medium">Data-Theft Offenses Contained</p>
                        <p className="text-sm text-muted-foreground">Offenses categorised as data breach or exfiltration</p>
                      </div>
                    </div>
                    <div className="text-right">
                      <p className="text-2xl font-bold text-purple-600">{latestMetric.dataBreachesPreventedEstimate}</p>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Zap className="h-5 w-5" />
                  Operational Efficiency
                </CardTitle>
                <CardDescription>Time and resource savings through automation</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="flex items-center justify-between p-3 bg-blue-50 dark:bg-blue-900/20 rounded-lg">
                    <div>
                      <p className="font-medium">Mean Time to Detect (MTTD)</p>
                      <p className="text-sm text-muted-foreground">Industry avg: 197 days</p>
                    </div>
                    <div className="text-right">
                      <p className="text-2xl font-bold text-blue-600">
                        {latestMetric.meanTimeToDetectMinutes === null ? "—" : `${latestMetric.meanTimeToDetectMinutes} min`}
                      </p>
                      {latestMetric.meanTimeToDetectMinutes === null ? (
                        <span className="text-xs text-muted-foreground">Not enough detections</span>
                      ) : (
                        <Badge variant="outline" className="text-green-600">
                          {fasterThan(latestMetric.meanTimeToDetectMinutes, INDUSTRY_MTTD_MINUTES)}
                        </Badge>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center justify-between p-3 bg-green-50 dark:bg-green-900/20 rounded-lg">
                    <div>
                      <p className="font-medium">Mean Time to Respond (MTTR)</p>
                      <p className="text-sm text-muted-foreground">Industry avg: 69 days</p>
                    </div>
                    <div className="text-right">
                      <p className="text-2xl font-bold text-green-600">
                        {latestMetric.meanTimeToRespondMinutes === null ? "—" : `${latestMetric.meanTimeToRespondMinutes} min`}
                      </p>
                      {latestMetric.meanTimeToRespondMinutes === null ? (
                        <span className="text-xs text-muted-foreground">Not enough resolutions</span>
                      ) : (
                        <Badge variant="outline" className="text-green-600">
                          {fasterThan(latestMetric.meanTimeToRespondMinutes, INDUSTRY_MTTR_MINUTES)}
                        </Badge>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center justify-between p-3 bg-purple-50 dark:bg-purple-900/20 rounded-lg">
                    <div>
                      <p className="font-medium">Automated Responses</p>
                      <p className="text-sm text-muted-foreground">SOAR playbook executions</p>
                    </div>
                    <div className="text-right">
                      <p className="text-2xl font-bold text-purple-600">{latestMetric.automatedResponsesCount}</p>
                      <p className="text-sm text-muted-foreground">This period</p>
                    </div>
                  </div>

                  <div className="flex items-center justify-between p-3 bg-yellow-50 dark:bg-yellow-900/20 rounded-lg">
                    <div>
                      <p className="font-medium">False Positives Reduced</p>
                      <p className="text-sm text-muted-foreground">Through AI tuning</p>
                    </div>
                    <div className="text-right">
                      <p className="text-2xl font-bold text-yellow-600">{latestMetric.falsePositivesReduced}%</p>
                      <p className="text-sm text-muted-foreground">Reduction</p>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <BarChart3 className="h-5 w-5" />
                  Operational Metrics
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  <div className="flex justify-between items-center">
                    <span className="text-sm">Logs Processed</span>
                    <span className="font-bold">{formatNumber(latestMetric.logsProcessed)}</span>
                  </div>
                  <div className="flex justify-between items-center">
                    <span className="text-sm">Alerts Generated</span>
                    <span className="font-bold">{formatNumber(latestMetric.alertsGenerated)}</span>
                  </div>
                  <div className="flex justify-between items-center">
                    <span className="text-sm">Offenses Investigated</span>
                    <span className="font-bold">{latestMetric.offensesInvestigated}</span>
                  </div>
                  <div className="flex justify-between items-center">
                    <span className="text-sm">Incidents Resolved</span>
                    <span className="font-bold">{latestMetric.incidentsResolved}</span>
                  </div>
                  <div className="flex justify-between items-center">
                    <span className="text-sm">Compliance Audits Supported</span>
                    <span className="font-bold">{latestMetric.complianceAuditsSupported}</span>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <PieChart className="h-5 w-5" />
                  Threat Cost Reference
                </CardTitle>
                <CardDescription>Industry average costs for security incidents</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 gap-4">
                  {threatValues.map((threat) => (
                    <div key={threat.id} className="p-3 border rounded-lg">
                      <p className="font-medium text-sm">{threat.displayName}</p>
                      <p className="text-xl font-bold text-red-600">{formatCurrency(threat.averageCostUsd)}</p>
                      <p className="text-xs text-muted-foreground">
                        Range: {formatCurrency(threat.minimumCostUsd)} - {formatCurrency(threat.maximumCostUsd)}
                      </p>
                      <p className="text-xs text-muted-foreground mt-1">
                        Recovery: ~{threat.recoveryTimeHours}h
                      </p>
                    </div>
                  ))}
                </div>
                <p className="text-xs text-muted-foreground mt-4 text-center">
                  Sources: IBM Cost of Data Breach Report 2024, Verizon DBIR 2024, Ponemon Institute
                </p>
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </RoleGuard>
  );
}