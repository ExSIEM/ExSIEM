import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Separator } from "@/components/ui/separator";
import SIEMNavigation from "@/components/SIEMNavigation";
import { RoleGuard } from "@/components/RoleGuard";
import {
  Shield,
  AlertTriangle,
  CheckCircle,
  Activity,
  Key,
  Database,
  Skull,
  TrendingUp,
  Info,
} from "lucide-react";
import { apiRequest } from "@/lib/queryClient";
import { formatNumber } from "@/lib/clock";

interface EnrichmentStats {
  cacheSize: number;
  cacheMaxSize: number;
  totalEnriched: number;
  totalMalicious: number;
  maliciousPct: number;
  vtCallCount: number;
  abuseCallCount: number;
  apiKeysConfigured: {
    virusTotal: boolean;
    abuseIPDB: boolean;
  };
  activeApiCalls: number;
  topMalicious: Array<{
    indicator: string;
    confidence: number;
    tags: string[];
  }>;
}

function StatCard({
  icon: Icon,
  label,
  value,
  sub,
  color,
}: {
  icon: React.ElementType;
  label: string;
  value: string | number;
  sub?: string;
  color?: string;
}) {
  return (
    <Card className="bg-card border-border">
      <CardContent className="pt-5 pb-4">
        <div className="flex items-start justify-between">
          <div>
            <p className="text-xs text-muted-foreground mb-1">{label}</p>
            <p className={`text-2xl font-bold ${color ?? "text-foreground"}`}>{value}</p>
            {sub && <p className="text-xs text-muted-foreground mt-1">{sub}</p>}
          </div>
          <div className="p-2 rounded-lg bg-muted">
            <Icon className={`h-5 w-5 ${color ?? "text-muted-foreground"}`} />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function IocEnrichmentPage({ embedded = false }: { embedded?: boolean } = {}) {
  const { data: stats, isLoading, isError: statsError } = useQuery<EnrichmentStats>({
    queryKey: ["/api/ioc/enrichment-stats"],
    queryFn: () =>
      apiRequest("/api/ioc/enrichment-stats", "GET").then((r: Response) => r.json()),
    staleTime: 15_000,
    refetchInterval: 30_000,
  });

  const hasAnyKey = stats?.apiKeysConfigured.virusTotal || stats?.apiKeysConfigured.abuseIPDB;

  return (
    <RoleGuard minimum="analyst">
      <div className="flex flex-col h-screen">
        {!embedded && <SIEMNavigation title="IOC Enrichment" icon={Shield} />}
        <div className="flex-1 flex flex-col min-h-0 overflow-y-auto">
          <div className="p-6 space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
              <div>
                <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
                  <Shield className="h-6 w-6 text-cyan-400" />
                  IOC Enrichment
                </h1>
                <p className="text-muted-foreground text-sm mt-1">
                  Automated threat intelligence enrichment via VirusTotal &amp; AbuseIPDB
                </p>
              </div>
              {!hasAnyKey && (
                <Badge variant="outline" className="border-yellow-600 text-yellow-400 gap-1">
                  <Info className="h-3 w-3" />
                  No external enrichment configured
                </Badge>
              )}
            </div>

            {/* No-key notice */}
            {stats && !hasAnyKey && (
              <Card className="bg-yellow-900/20 border-yellow-700/50">
                <CardContent className="pt-4 pb-4">
                  <div className="flex items-start gap-3">
                    <Info className="h-4 w-4 text-yellow-400 flex-shrink-0 mt-0.5" />
                    <div>
                      <p className="text-sm font-medium text-yellow-300">No external enrichment configured</p>
                      <p className="text-xs text-yellow-500 mt-1">
                        Set <code className="bg-yellow-900/50 px-1 rounded">VIRUSTOTAL_API_KEY</code> and/or{" "}
                        <code className="bg-yellow-900/50 px-1 rounded">ABUSEIPDB_API_KEY</code> environment
                        variables to enable real-time threat intelligence. Local heuristics are active as a fallback.
                      </p>
                    </div>
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Stats grid */}
            {isLoading ? (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                {[...Array(4)].map((_, i) => (
                  <Card key={i} className="bg-card border-border animate-pulse h-28" />
                ))}
              </div>
            ) : stats ? (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <StatCard
                  icon={Database}
                  label="Cache entries"
                  value={stats.cacheSize}
                  sub={`of ${formatNumber(stats.cacheMaxSize)} max`}
                  color="text-cyan-400"
                />
                <StatCard
                  icon={Activity}
                  label="Total enriched"
                  value={stats.totalEnriched}
                  sub="since last restart"
                  color="text-blue-400"
                />
                <StatCard
                  icon={Skull}
                  label="Malicious"
                  value={`${stats.maliciousPct}%`}
                  sub={`${stats.totalMalicious} indicators flagged`}
                  color={stats.maliciousPct > 20 ? "text-red-400" : "text-orange-400"}
                />
                <StatCard
                  icon={TrendingUp}
                  label="API calls"
                  value={stats.vtCallCount + stats.abuseCallCount}
                  sub={`VT: ${stats.vtCallCount} / AbuseIPDB: ${stats.abuseCallCount}`}
                  color="text-purple-400"
                />
              </div>
            ) : null}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              {/* API Key Status */}
              <Card className="bg-card border-border">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium text-muted-foreground flex items-center gap-2">
                    <Key className="h-4 w-4 text-cyan-400" />
                    API Integration Status
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <div className="w-2 h-2 rounded-full bg-purple-400" />
                      <span className="text-sm text-muted-foreground">VirusTotal</span>
                    </div>
                    {stats?.apiKeysConfigured.virusTotal ? (
                      <Badge className="bg-green-900/50 text-green-300 border-green-700 text-xs gap-1">
                        <CheckCircle className="h-3 w-3" />
                        Configured
                      </Badge>
                    ) : (
                      <Badge variant="outline" className="border-border text-muted-foreground text-xs">
                        Not configured
                      </Badge>
                    )}
                  </div>
                  <Separator className="bg-muted" />
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <div className="w-2 h-2 rounded-full bg-orange-400" />
                      <span className="text-sm text-muted-foreground">AbuseIPDB</span>
                    </div>
                    {stats?.apiKeysConfigured.abuseIPDB ? (
                      <Badge className="bg-green-900/50 text-green-300 border-green-700 text-xs gap-1">
                        <CheckCircle className="h-3 w-3" />
                        Configured
                      </Badge>
                    ) : (
                      <Badge variant="outline" className="border-border text-muted-foreground text-xs">
                        Not configured
                      </Badge>
                    )}
                  </div>
                  <Separator className="bg-muted" />
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-muted-foreground">Active API calls right now</span>
                    <span className="text-xs font-mono text-cyan-400">{stats?.activeApiCalls ?? 0} / 4</span>
                  </div>
                </CardContent>
              </Card>

              {/* Cache utilization */}
              <Card className="bg-card border-border">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-medium text-muted-foreground flex items-center gap-2">
                    <Database className="h-4 w-4 text-cyan-400" />
                    Cache Utilization
                  </CardTitle>
                  <CardDescription className="text-xs text-muted-foreground">
                    In-process LRU cache · 1-hour TTL
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  {stats ? (
                    <>
                      <div className="flex justify-between text-xs text-muted-foreground mb-1">
                        <span>{formatNumber(stats.cacheSize)} entries</span>
                        <span>{formatNumber(stats.cacheMaxSize)} max</span>
                      </div>
                      <Progress
                        value={stats.cacheMaxSize > 0 ? Math.round((stats.cacheSize / stats.cacheMaxSize) * 100) : 0}
                        className="h-2"
                      />
                      <div className="grid grid-cols-2 gap-2 pt-2">
                        <div className="text-center p-2 rounded bg-muted">
                          <p className="text-xs text-muted-foreground">Clean</p>
                          <p className="text-sm font-bold text-green-400">
                            {stats.totalEnriched - stats.totalMalicious}
                          </p>
                        </div>
                        <div className="text-center p-2 rounded bg-muted">
                          <p className="text-xs text-muted-foreground">Malicious</p>
                          <p className="text-sm font-bold text-red-400">{stats.totalMalicious}</p>
                        </div>
                      </div>
                    </>
                  ) : (
                    <div className={`py-8 text-center text-sm ${statsError ? "text-red-500" : "text-muted-foreground"}`}>
                      {statsError ? "Couldn't load enrichment stats. Please retry." : "Loading..."}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Top 5 malicious IPs */}
            <Card className="bg-card border-border">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-red-400" />
                  Top Malicious Indicators (Recent)
                </CardTitle>
              </CardHeader>
              <CardContent>
                {!stats || stats.topMalicious.length === 0 ? (
                  <div className="py-8 text-center text-muted-foreground">
                    <Shield className="h-8 w-8 mx-auto mb-2 opacity-30" />
                    <p className="text-sm">No malicious indicators enriched yet</p>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {stats.topMalicious.map((item, i) => (
                      <div
                        key={i}
                        className="flex items-center gap-3 p-2.5 rounded-lg bg-muted/60 border border-border"
                      >
                        <Skull className="h-4 w-4 text-red-400 flex-shrink-0" />
                        <span className="font-mono text-sm text-foreground flex-1 truncate">
                          {item.indicator}
                        </span>
                        <div className="flex items-center gap-1 flex-shrink-0">
                          <div className="h-1.5 w-16 rounded bg-muted">
                            <div
                              className="h-full rounded bg-red-500"
                              style={{ width: `${item.confidence}%` }}
                            />
                          </div>
                          <span className="text-xs text-red-400 w-8 text-right">{item.confidence}%</span>
                        </div>
                        <div className="flex gap-1 flex-shrink-0 flex-wrap max-w-48">
                          {item.tags.slice(0, 3).map(tag => (
                            <span
                              key={tag}
                              className="text-[10px] px-1.5 py-0.5 rounded bg-red-900/40 text-red-300 border border-red-800"
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </RoleGuard>
  );
}

