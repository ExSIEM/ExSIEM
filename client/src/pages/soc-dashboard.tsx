import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery } from "@tanstack/react-query";
import { useLocation } from "wouter";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { 
  Activity, 
  AlertTriangle, 
  Shield, 
  TrendingUp, 
  Server, 
  RefreshCw,
  Brain,
  Target,
  CheckCircle,
  AlertCircle,
  Zap,
  ArrowLeft
} from "lucide-react";

interface DataSource {
  id: string;
  name: string;
  type: string;
  status: string;
  connectionStatus: string;
  vendor?: string;
  eventsPerDay: number;
  position?: { x: number; y: number };
}

interface CaseProcessingMetrics {
  totalCases: number;
  automatedCases: number;
  manualCases: number;
  resolvedCases: number;
  openCases: number;
  escalatedCases: number;
}

interface SocDashboardData {
  dataSources: DataSource[];
  currentIssues: number;
  caseMetrics: CaseProcessingMetrics;
}

export default function SocDashboard() {
  const [location, setLocation] = useLocation();
  const [refreshKey, setRefreshKey] = useState(0);

  // Fetch real data from APIs - use consistent query keys for cache sharing
  const { data: logSources = [], isLoading: sourcesLoading, isError: dashboardError, refetch: refetchSources } = useQuery({
    queryKey: ['/api/siem/log-sources'],
  });

  const { data: offenses = [], isLoading: offensesLoading, refetch: refetchOffenses } = useQuery({
    queryKey: ['/api/offenses'],
  });

  const { data: networkAssets = [], isLoading: assetsLoading, refetch: refetchAssets } = useQuery({
    queryKey: ['/api/network-assets'],
  });

  // Fetch system status for threat score alignment with home page
  const { data: systemStatus } = useQuery<any>({
    queryKey: ['/api/system-status'],
  });

  const { data: sourceHealth } = useQuery<any>({
    queryKey: ['/api/source-health'],
    refetchInterval: 60000, // Check every minute
  });

  const { data: breachRisk } = useQuery<any>({
    queryKey: ['/api/breach-likelihood'],
    refetchInterval: 5 * 60 * 1000,
  });

  const isLoading = sourcesLoading || offensesLoading || assetsLoading;

  // Calculate high-risk assets (vulnerability score > 7)
  const highRiskAssets = Array.isArray(networkAssets) 
    ? networkAssets.filter((a: any) => a.vulnerabilityScore && a.vulnerabilityScore > 7)
    : [];
  
  // Calculate overall threat level
  const openOffenses = Array.isArray(offenses) 
    ? offenses.filter((o: any) => o.status === 'open' || o.status === 'investigating' || o.status === 'new')
    : [];
  
  const criticalOffenses = openOffenses.filter((o: any) => o.severity === 'critical' || o.severity === 'high');
  
  // Threat level: critical (3), high (2), medium (1), low (0)
  const threatLevel = criticalOffenses.length > 0 ? 3 
    : openOffenses.length > 0 ? 2 
    : highRiskAssets.length > 0 ? 1 
    : 0;
  
  const threatLevelText = ['Secure', 'Elevated', 'High', 'Critical'][threatLevel];
  const threatLevelColor = ['text-green-400', 'text-yellow-400', 'text-orange-400', 'text-red-400'][threatLevel];
  const threatLevelBg = ['bg-green-900/30 border-green-400/30', 'bg-yellow-900/30 border-yellow-400/30', 'bg-orange-900/30 border-orange-400/30', 'bg-red-900/30 border-red-400/30'][threatLevel];

  // Transform real data into dashboard format
  const data: SocDashboardData = {
    dataSources: Array.isArray(logSources) ? logSources.map((source: any, index: number) => ({
      id: source.id?.toString() || index.toString(),
      name: source.name || 'Unknown Source',
      type: source.sourceType || source.protocol || 'unknown',
      status: source.isActive ? 'active' : 'inactive',
      connectionStatus: source.isActive ? 'connected' : 'disconnected',
      vendor: source.vendor || 'Custom',
      eventsPerDay: source.eventsPerSecond ? source.eventsPerSecond * 86400 : 0,
      position: { x: 50, y: 100 + (index * 80) }
    })) : [],
    currentIssues: Array.isArray(offenses) ? offenses.filter((o: any) => o.status === 'open' || o.status === 'investigating').length : 0,
    caseMetrics: {
      totalCases: Array.isArray(offenses) ? offenses.length : 0,
      automatedCases: 0,
      manualCases: Array.isArray(offenses) ? offenses.length : 0,
      resolvedCases: Array.isArray(offenses) ? offenses.filter((o: any) => o.status === 'resolved' || o.status === 'closed').length : 0,
      openCases: Array.isArray(offenses) ? offenses.filter((o: any) => o.status === 'open' || o.status === 'new').length : 0,
      escalatedCases: Array.isArray(offenses) ? offenses.filter((o: any) => o.status === 'escalated').length : 0
    }
  };

  const refetch = () => {
    refetchSources();
    refetchOffenses();
    refetchAssets();
  };

  const handleRefresh = () => {
    setRefreshKey(prev => prev + 1);
    refetch();
  };

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'connected': return 'bg-green-500';
      case 'disconnected': return 'bg-red-500';
      case 'error': return 'bg-red-500';
      default: return 'bg-yellow-500';
    }
  };

  const getTypeIcon = (type: string) => {
    switch (type) {
      case 'windows': return <Server className="h-4 w-4" />;
      case 'linux': return <Server className="h-4 w-4" />;
      case 'firewall': return <Shield className="h-4 w-4" />;
      case 'endpoint': return <Target className="h-4 w-4" />;
      case 'cloud': return <Activity className="h-4 w-4" />;
      default: return <Server className="h-4 w-4" />;
    }
  };

  if (dashboardError) {
    return (
      <div className="text-center py-8 text-red-500">
        <p>Failed to load dashboard data. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="min-h-screen bg-gray-950 text-white p-6">
        <div className="flex items-center justify-between mb-8">
          <div className="flex items-center gap-4">
            <Skeleton className="h-9 w-20 bg-gray-800" />
            <div>
              <Skeleton className="h-8 w-72 bg-gray-800" />
              <Skeleton className="h-4 w-56 mt-2 bg-gray-800" />
            </div>
          </div>
          <Skeleton className="h-10 w-28 bg-gray-800" />
        </div>
        <div className="grid grid-cols-12 gap-6">
          <div className="col-span-4">
            <Card className="bg-gray-900/50 border-gray-800 h-full">
              <CardHeader>
                <Skeleton className="h-5 w-32 bg-gray-800" />
              </CardHeader>
              <CardContent className="space-y-4">
                {[1, 2, 3, 4].map((i) => (
                  <Skeleton key={i} className="h-16 w-full bg-gray-800 rounded-lg" />
                ))}
              </CardContent>
            </Card>
          </div>
          <div className="col-span-4 flex flex-col items-center justify-center gap-4">
            <Card className="w-full bg-gray-900/50 border-gray-800">
              <CardContent className="p-4">
                <Skeleton className="h-12 w-full bg-gray-800" />
              </CardContent>
            </Card>
            <Card className="bg-gray-900/50 border-gray-800 p-8">
              <CardContent className="flex flex-col items-center">
                <Skeleton className="h-48 w-48 rounded-full bg-gray-800" />
              </CardContent>
            </Card>
          </div>
          <div className="col-span-4">
            <Card className="bg-gray-900/50 border-gray-800 h-full">
              <CardHeader>
                <Skeleton className="h-5 w-40 bg-gray-800" />
              </CardHeader>
              <CardContent className="space-y-6">
                <Skeleton className="h-20 w-full bg-gray-800 rounded-lg" />
                <Skeleton className="h-20 w-full bg-gray-800 rounded-lg" />
                <div className="grid grid-cols-2 gap-4">
                  <Skeleton className="h-20 bg-gray-800 rounded-lg" />
                  <Skeleton className="h-20 bg-gray-800 rounded-lg" />
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-gray-950 text-white p-6" data-testid="soc-dashboard">
        {/* Header */}
        <div className="flex items-center justify-between mb-8">
          <div className="flex items-center gap-4">
            <Button 
              onClick={() => setLocation('/')}
              variant="outline" 
              size="sm"
              className="border-cyan-400/30 text-cyan-400 hover:bg-cyan-400/10"
              data-testid="button-back-to-home"
            >
              <ArrowLeft className="h-4 w-4 mr-2" />
              Back
            </Button>
            <div>
              <h1 className="text-3xl font-bold bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent">
                Security Operations Center
              </h1>
              <p className="text-gray-500 dark:text-gray-400 mt-2">Real-time threat detection and response dashboard</p>
            </div>
          </div>
          <Button 
            onClick={handleRefresh}
            variant="outline" 
            className="border-cyan-400/30 text-cyan-400 hover:bg-cyan-400/10"
            data-testid="button-refresh-dashboard"
          >
            <RefreshCw className="h-4 w-4 mr-2" />
            Refresh
          </Button>
        </div>

        <div className="grid grid-cols-12 gap-6 h-full">
          {/* Left Panel - Data Sources Flow */}
          <div className="col-span-4">
            <Card className="bg-gray-900/50 border-cyan-400/20 h-full">
              <CardHeader>
                <CardTitle className="text-cyan-400 flex items-center gap-2">
                  <Activity className="h-5 w-5" />
                  Data Sources
                </CardTitle>
              </CardHeader>
              <CardContent>
                {/* Source Health Summary */}
                {sourceHealth?.summary && (
                  <div className="mb-4 p-3 rounded-lg bg-gray-800/60 border border-gray-700/50">
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-xs text-gray-400 uppercase tracking-wider">Health</span>
                      <span className="text-xs text-cyan-400">{sourceHealth.summary.total} sources</span>
                    </div>
                    <div className="grid grid-cols-4 gap-2 text-center">
                      <div>
                        <p className="text-lg font-bold text-green-400">{sourceHealth.summary.active}</p>
                        <p className="text-[10px] text-gray-500 uppercase">Active</p>
                      </div>
                      <div>
                        <p className="text-lg font-bold text-yellow-400">{sourceHealth.summary.silent}</p>
                        <p className="text-[10px] text-gray-500 uppercase">Silent</p>
                      </div>
                      <div>
                        <p className="text-lg font-bold text-red-400">{sourceHealth.summary.dead}</p>
                        <p className="text-[10px] text-gray-500 uppercase">Dead</p>
                      </div>
                      <div>
                        <p className="text-lg font-bold text-gray-400">{sourceHealth.summary.disabled}</p>
                        <p className="text-[10px] text-gray-500 uppercase">Off</p>
                      </div>
                    </div>
                    {(sourceHealth.summary.dead > 0 || sourceHealth.summary.silent > 0) && (
                      <div className="mt-2 pt-2 border-t border-gray-700/50 text-[10px] text-yellow-400">
                        ⚠️ {sourceHealth.summary.dead + sourceHealth.summary.silent} source(s) need attention
                      </div>
                    )}
                  </div>
                )}

                <div className="space-y-4">
                  {data.dataSources.map((source, index) => (
                    <div key={source.id} className="relative">
                      <div className="flex items-center gap-3 p-3 rounded-lg bg-gray-800/50 border border-gray-700/50">
                        <div className="flex items-center gap-2">
                          {getTypeIcon(source.type)}
                          <div className={`w-3 h-3 rounded-full ${getStatusColor(source.connectionStatus)}`}></div>
                        </div>
                        <div className="flex-1 min-w-0">
                          <p className="text-sm font-medium text-white truncate">{source.name}</p>
                          <p className="text-xs text-gray-400">{source.vendor}</p>
                        </div>
                        <div className="text-right">
                          <p className="text-xs text-cyan-400">{source.eventsPerDay.toLocaleString()}</p>
                          <p className="text-xs text-gray-500">events/day</p>
                        </div>
                      </div>
                    
                      {/* Connection line to next item */}
                      {index < data.dataSources.length - 1 && (
                        <div className="absolute left-6 top-full w-px h-4 bg-gradient-to-b from-cyan-400/50 to-transparent"></div>
                      )}
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Center Panel - Threat Level & Issues */}
          <div className="col-span-4 flex flex-col items-center justify-center gap-4">
            {/* Threat Level Banner */}
            <Card className={`w-full border ${threatLevelBg}`}>
              <CardContent className="p-4 flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <Shield className={`h-6 w-6 ${threatLevelColor}`} />
                  <div>
                    <p className="text-xs text-gray-400">THREAT LEVEL</p>
                    <p className={`text-lg font-bold ${threatLevelColor}`} data-testid="text-threat-level">
                      {threatLevelText}
                    </p>
                  </div>
                </div>
                <div className="text-right">
                  <p className="text-xs text-gray-400">High Risk Assets</p>
                  <p className={`text-lg font-bold ${highRiskAssets.length > 0 ? 'text-orange-400' : 'text-gray-500'}`} data-testid="text-high-risk-assets">
                    {highRiskAssets.length}
                  </p>
                </div>
              </CardContent>
            </Card>

            {/* Issues Circle */}
            <Card className="bg-gray-900/50 border-cyan-400/20 p-8">
              <CardContent className="flex flex-col items-center">
                <div className="relative">
                  {/* Outer circle with rotating dots */}
                  <div className="w-48 h-48 rounded-full border-2 border-cyan-400/30 relative">
                    {Array.from({ length: 12 }).map((_, i) => (
                      <div
                        key={i}
                        className={`absolute w-2 h-2 rounded-full ${
                          i < data.currentIssues ? 'bg-red-400' : 'bg-gray-600'
                        }`}
                        style={{
                          top: '50%',
                          left: '50%',
                          transform: `translate(-50%, -50%) rotate(${i * 30}deg) translateY(-90px)`,
                        }}
                      />
                    ))}
                  </div>
                
                  {/* Center content */}
                  <div className="absolute inset-0 flex flex-col items-center justify-center">
                    <div className={`text-6xl font-bold ${data.currentIssues > 0 ? 'text-red-400' : 'text-green-400'}`} data-testid="text-current-issues">
                      {data.currentIssues}
                    </div>
                    <div className="text-xl text-gray-300 mt-2">ISSUES</div>
                    <div className="text-sm text-gray-500 mt-1">Active Offenses</div>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Right Panel - Case Flow */}
          <div className="col-span-4">
            <Card className="bg-gray-900/50 border-cyan-400/20 h-full">
              <CardHeader>
                <CardTitle className="text-cyan-400 flex items-center gap-2">
                  <TrendingUp className="h-5 w-5" />
                  Case Processing Flow
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-6">
                  {/* Automated Cases */}
                  <div className="relative">
                    <div className="flex items-center justify-between p-4 rounded-lg bg-blue-900/30 border border-blue-400/30">
                      <div className="flex items-center gap-3">
                        <Zap className="h-5 w-5 text-blue-400" />
                        <div>
                          <p className="text-sm font-medium text-blue-400">AUTOMATED</p>
                          <p className="text-xs text-gray-400">AI Processing</p>
                        </div>
                      </div>
                      <div className="text-2xl font-bold text-blue-400" data-testid="text-automated-cases">
                        {data.caseMetrics.automatedCases}
                      </div>
                    </div>
                  
                    {/* Flow line down */}
                    <div className="absolute left-1/2 top-full w-px h-6 bg-gradient-to-b from-blue-400/50 to-cyan-400/50 transform -translate-x-0.5"></div>
                  </div>

                  {/* Manual Cases */}
                  <div className="relative">
                    <div className="flex items-center justify-between p-4 rounded-lg bg-cyan-900/30 border border-cyan-400/30">
                      <div className="flex items-center gap-3">
                        <Brain className="h-5 w-5 text-cyan-400" />
                        <div>
                          <p className="text-sm font-medium text-cyan-400">MANUAL</p>
                          <p className="text-xs text-gray-400">Analyst Review</p>
                        </div>
                      </div>
                      <div className="text-2xl font-bold text-cyan-400" data-testid="text-manual-cases">
                        {data.caseMetrics.manualCases}
                      </div>
                    </div>
                  
                    {/* Flow line down */}
                    <div className="absolute left-1/2 top-full w-px h-6 bg-gradient-to-b from-cyan-400/50 to-gray-400/50 transform -translate-x-0.5"></div>
                  </div>

                  {/* Resolution Status */}
                  <div className="grid grid-cols-2 gap-4">
                    <div className="p-3 rounded-lg bg-green-900/30 border border-green-400/30">
                      <div className="flex items-center gap-2 mb-2">
                        <CheckCircle className="h-4 w-4 text-green-400" />
                        <p className="text-xs font-medium text-green-400">RESOLVED</p>
                      </div>
                      <div className="text-xl font-bold text-green-400" data-testid="text-resolved-cases">
                        {data.caseMetrics.resolvedCases}
                      </div>
                    </div>
                  
                    <div className="p-3 rounded-lg bg-yellow-900/30 border border-yellow-400/30">
                      <div className="flex items-center gap-2 mb-2">
                        <AlertCircle className="h-4 w-4 text-yellow-400" />
                        <p className="text-xs font-medium text-yellow-400">OPEN</p>
                      </div>
                      <div className="text-xl font-bold text-yellow-400" data-testid="text-open-cases">
                        {data.caseMetrics.openCases}
                      </div>
                    </div>
                  </div>

                  {/* Total Cases Summary */}
                  <div className="pt-4 border-t border-gray-700">
                    <div className="flex items-center justify-between">
                      <p className="text-sm text-gray-400">Total Cases Today</p>
                      <div className="text-lg font-bold text-white" data-testid="text-total-cases">
                        {data.caseMetrics.totalCases}
                      </div>
                    </div>
                  </div>

                  {/* Breach Likelihood Widget */}
                  {breachRisk && (
                    <div className={`mt-4 pt-4 border-t border-gray-700 rounded-lg p-3 ${
                      breachRisk.riskLevel === 'critical' ? 'bg-red-900/40 border border-red-500/50' :
                      breachRisk.riskLevel === 'high' ? 'bg-orange-900/40 border border-orange-500/50' :
                      'bg-gray-800/40 border border-gray-600/30'
                    }`}>
                      <div className="flex items-center justify-between mb-2">
                        <p className="text-xs font-medium text-gray-300">BREACH LIKELIHOOD (24H)</p>
                        <span className={`text-xs px-2 py-0.5 rounded font-bold ${
                          breachRisk.riskLevel === 'critical' ? 'bg-red-600 text-white' :
                          breachRisk.riskLevel === 'high' ? 'bg-orange-600 text-white' :
                          breachRisk.riskLevel === 'medium' ? 'bg-yellow-600 text-black' :
                          'bg-green-700 text-white'
                        }`}>{(breachRisk.riskLevel || 'low').toUpperCase()}</span>
                      </div>
                      <div className="grid grid-cols-3 gap-2 text-center">
                        {[['1H', breachRisk.probability1h], ['4H', breachRisk.probability4h], ['24H', breachRisk.probability24h]].map(([label, prob]) => (
                          <div key={label as string}>
                            <div className={`text-lg font-bold ${Number(prob) > 0.7 ? 'text-red-400' : Number(prob) > 0.4 ? 'text-orange-400' : 'text-green-400'}`}>
                              {Math.round(Number(prob) * 100)}%
                            </div>
                            <div className="text-xs text-gray-500">{label as string}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </RoleGuard>
  );
}