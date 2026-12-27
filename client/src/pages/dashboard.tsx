import { useQuery } from "@tanstack/react-query";
import { RoleGuard } from "@/components/RoleGuard";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Brain, Bell, User, ArrowLeft, Globe, Activity, Shield, Target, AlertTriangle, Eye, Network, Zap, ExternalLink, Hash, Mail, Database, X, Copy, Search, MapPin, Clock, Download, Settings, TrendingUp, BarChart3, Loader2 } from "lucide-react";
import { ThemeToggle } from "@/components/ui/theme-toggle";
import { useAuth } from "@/hooks/useAuth";
import { useRole } from "@/hooks/useRole";
import { visibleQuickActions } from "@/lib/quickActions";
import { Link, useLocation } from "wouter";
import FileUpload from "@/components/FileUpload";
import ProcessingPipeline from "@/components/ProcessingPipeline";
import AIModelCard from "@/components/AIModelCard";
import CostReductionChart from "@/components/CostReductionChart";
import InsightsPanel from "@/components/InsightsPanel";
import ReportGenerator from "@/components/ReportGenerator";
import MetricsCard from "@/components/MetricsCard";
import { useState, useEffect, useMemo } from "react";
import { copyText } from "@/lib/copyText";
import { PageContainer } from "@/components/layout/PageContainer";
import { ReadinessCard } from "@/components/ReadinessCard";
import type { SystemMetrics, AiModelStatus } from "@shared/schema";
import {
  SecurityGauge,
  ThreatHeatmap,
  ThreatRadarChart,
  SeverityDonut,
  ThreatTrendChart,
  EnhancedMetricCard,
  ThreatTimeline,
  AttackVectorChart,
  Sparkline
} from "@/components/charts/EnhancedCharts";
import { formatDateTime, formatNumber, formatTick, formatTime } from "@/lib/clock";
import { useClockPreference } from "@/hooks/useClockPreference";

// Enhanced Threat Interface
interface ThreatEvent {
  id: number;
  timestamp: Date;
  type: string;
  source: string;
  severity: string;
  description: string;
  cvss: number;
  geolocation: {
    country: string;
    city: string;
    lat: number;
    lng: number;
  };
  affectedAssets: number;
  mispEvent?: {
    id: string;
    url: string;
    tags: string[];
    threat_level: string;
    published: boolean;
  } | null;
  iocs: {
    type: string;
    value: string;
    confidence: number;
    source: string;
    malware_family?: string;
  }[];
  attackTechniques: string[];
  threatActor: string;
  campaign: string;
}

interface IOCEntry {
  id: string;
  type: 'IP' | 'Domain' | 'URL' | 'Hash' | 'Email' | 'Registry' | 'File';
  value: string;
  confidence: number;
  source: string;
  tags: string[];
  description?: string;
  firstSeen: Date;
  lastSeen: Date;
  threatLevel: 'low' | 'medium' | 'high' | 'critical';
  isActive: boolean;
}

interface RefSet {
  id: string;
  name: string;
  description: string;
  iocCount: number;
  createdAt: Date;
  updatedAt: Date;
  category: string;
  isPublic: boolean;
}

// Dashboard Stats Interface
interface DashboardStats {
  threatEvents: any[];
  /** Every offense the tenant has ever had, by severity (all time). */
  severityDistribution: { critical: number; high: number; medium: number; low: number };
  /** Offenses still in the queue (open / investigating), by severity — what
   *  the "current" tiles read. */
  activeSeverityDistribution?: { critical: number; high: number; medium: number; low: number };
  totalOffenses: number;
  openOffenses: number;
  resolvedOffenses: number;
  logSourcesCount: number;
  iocsCount: number;
  attackTypeDistribution: { [key: string]: number };
  attackPatterns: { [key: string]: number };
  recentOffenses: any[];
  heatmapData?: { hour: number; day: string; value: number }[];
}

// Real-Time Threat Visualization Components

// Severity Distribution showing real threat data
function SeverityDistributionCard({ stats, loading }: { stats?: DashboardStats; loading?: boolean }) {
  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical": return "bg-red-600";
      case "high": return "bg-orange-500";
      case "medium": return "bg-yellow-500";
      default: return "bg-green-500";
    }
  };

  const total = stats ? 
    stats.severityDistribution.critical + stats.severityDistribution.high + 
    stats.severityDistribution.medium + stats.severityDistribution.low : 0;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center space-x-2">
          <Globe className="h-5 w-5 text-blue-600" />
          <span>Threat Severity Distribution</span>
          <Badge variant="outline" className="text-xs">Live Data</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="h-64 bg-sidebar text-sidebar-foreground rounded-lg relative overflow-hidden p-4">
          {loading ? (
            <div className="flex items-center justify-center h-full text-sidebar-foreground/60">
              <div className="flex items-center gap-2 text-sm">
                <Loader2 className="h-4 w-4 animate-spin" /> Loading severity data…
              </div>
            </div>
          ) : total === 0 ? (
            <div className="flex items-center justify-center h-full text-sidebar-foreground/60">
              <div className="text-center">
                <Shield className="h-12 w-12 mx-auto mb-2 opacity-50" />
                <p>No threats detected</p>
                <p className="text-xs mt-1">Your environment is secure</p>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              {['critical', 'high', 'medium', 'low'].map((severity) => {
                const count = stats?.severityDistribution[severity as keyof typeof stats.severityDistribution] || 0;
                const percentage = total > 0 ? (count / total) * 100 : 0;
                return (
                  <div key={severity} className="space-y-1">
                    <div className="flex justify-between text-sm">
                      <span className="capitalize">{severity}</span>
                      <span>{count} ({percentage.toFixed(1)}%)</span>
                    </div>
                    <div className="h-3 bg-sidebar-accent rounded-full overflow-hidden">
                      <div 
                        className={`h-full ${getSeverityColor(severity)} transition-all duration-500`}
                        style={{ width: `${percentage}%` }}
                      />
                    </div>
                  </div>
                );
              })}
              <div className="pt-4 border-t border-sidebar-border">
                <div className="text-center">
                  <p className="text-2xl font-bold">{total}</p>
                  <p className="text-xs text-sidebar-foreground/60">Total Offenses</p>
                </div>
              </div>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

// Live Threat Feed showing real security events from offenses
function LiveThreatFeed({ stats, loading }: { stats?: DashboardStats; loading?: boolean }) {
  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical": return "text-red-600 bg-red-50 dark:bg-red-900/20";
      case "high": return "text-orange-600 bg-orange-50 dark:bg-orange-900/20";
      case "medium": return "text-yellow-600 bg-yellow-50 dark:bg-yellow-900/20";
      default: return "text-muted-foreground bg-muted";
    }
  };

  const threatEvents = Array.isArray(stats?.threatEvents) ? stats.threatEvents : [];

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center space-x-2">
          <Activity className="h-5 w-5 text-red-600" />
          <span>Recent Security Events</span>
          <Badge variant="outline" className="text-xs">Live Data</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="space-y-3 max-h-64 overflow-y-auto">
          {loading ? (
            <div className="flex items-center justify-center h-32 text-muted-foreground">
              <div className="flex items-center gap-2 text-sm">
                <Loader2 className="h-4 w-4 animate-spin" /> Loading events…
              </div>
            </div>
          ) : threatEvents.length === 0 ? (
            <div className="flex items-center justify-center h-32 text-muted-foreground">
              <div className="text-center">
                <Shield className="h-10 w-10 mx-auto mb-2 opacity-50" />
                <p className="text-sm">No recent security events</p>
                <p className="text-xs mt-1">Events will appear here as they're detected</p>
              </div>
            </div>
          ) : (
            threatEvents.map((event: any) => (
              <Link key={event.id} href={`/offenses/${event.id}`}>
                <div 
                  className="border border-border rounded-lg p-3 transition-all duration-300 hover:bg-muted cursor-pointer hover:border-primary/50 hover:shadow-md"
                  data-testid={`threat-event-${event.id}`}
                >
                  <div className="flex items-center justify-between mb-2">
                    <div className="flex items-center space-x-2">
                      <Badge className={getSeverityColor(event.severity)}>
                        {(event.severity || 'medium').toUpperCase()}
                      </Badge>
                      <Badge variant="outline" className="text-xs">
                        {event.status || 'open'}
                      </Badge>
                    </div>
                    <span className="text-xs text-muted-foreground">
                      {formatDateTime(event.timestamp)}
                    </span>
                  </div>
                  <h4 className="font-semibold text-sm text-foreground">{event.type}</h4>
                  <p className="text-xs text-muted-foreground mb-2 line-clamp-2">{event.description}</p>
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-1 text-xs text-muted-foreground">
                      <Network className="h-3 w-3" />
                      <span>Source: {event.source}</span>
                    </div>
                    {event.destinationIp && (
                      <div className="flex items-center space-x-1 text-xs text-muted-foreground">
                        <Target className="h-3 w-3" />
                        <span>Dest: {event.destinationIp}</span>
                      </div>
                    )}
                  </div>
                </div>
              </Link>
            ))
          )}
        </div>
        {threatEvents.length > 0 && (
          <div className="mt-3 pt-3 border-t border-border">
            <Button variant="outline" size="sm" className="w-full" data-testid="button-view-all-offenses" onClick={() => window.location.href = "/offenses"}>
              View All Offenses ({stats?.totalOffenses || 0})
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// Attack Pattern Visualization - Using Real Data
function AttackPatternChart({ stats }: { stats?: DashboardStats }) {
  const attackTypes = stats?.attackTypeDistribution || {};
  const entries = Object.entries(attackTypes);
  const total = entries.reduce((sum, [_, count]) => sum + (count as number), 0);
  
  const colors = ['#ef4444', '#f97316', '#eab308', '#8b5cf6', '#06b6d4', '#10b981'];

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center space-x-2">
          <Target className="h-5 w-5 text-purple-600" />
          <span>Offense Categories</span>
          <Badge variant="outline" className="text-xs">Live Data</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="h-64">
          {entries.length === 0 ? (
            <div className="flex items-center justify-center h-full text-muted-foreground">
              <div className="text-center">
                <Target className="h-10 w-10 mx-auto mb-2 opacity-50" />
                <p className="text-sm">No offense data</p>
                <p className="text-xs mt-1">Categories will appear as offenses are detected</p>
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              {entries.slice(0, 6).map(([category, count], index) => {
                const percentage = total > 0 ? ((count as number) / total) * 100 : 0;
                return (
                  <div key={category} className="space-y-1">
                    <div className="flex justify-between text-sm">
                      <span className="text-foreground/80 truncate">{category}</span>
                      <span className="text-muted-foreground">{count as number} ({percentage.toFixed(0)}%)</span>
                    </div>
                    <div className="h-2 bg-muted rounded-full overflow-hidden">
                      <div 
                        className="h-full rounded-full transition-all duration-500"
                        style={{ 
                          width: `${percentage}%`,
                          backgroundColor: colors[index % colors.length]
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

// Network Status Overview - Using Real Data
function NetworkStatusCard({ stats, loading }: { stats?: DashboardStats; loading?: boolean }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center space-x-2">
          <Network className="h-5 w-5 text-blue-600" />
          <span>System Overview</span>
          <Badge variant="outline" className="text-xs">Live Data</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent>
        {loading ? (
          <div className="flex items-center justify-center h-32 text-muted-foreground">
            <div className="flex items-center gap-2 text-sm">
              <Loader2 className="h-4 w-4 animate-spin" /> Loading system overview…
            </div>
          </div>
        ) : (
        <div className="grid grid-cols-2 gap-4">
          <div className="text-center p-4 bg-muted rounded-lg">
            <Database className="h-8 w-8 mx-auto mb-2 text-blue-600" />
            <p className="text-2xl font-bold text-foreground">{stats?.logSourcesCount || 0}</p>
            <p className="text-xs text-muted-foreground">Log Sources</p>
          </div>
          <div className="text-center p-4 bg-muted rounded-lg">
            <Target className="h-8 w-8 mx-auto mb-2 text-purple-600" />
            <p className="text-2xl font-bold text-foreground">{stats?.iocsCount || 0}</p>
            <p className="text-xs text-muted-foreground">IOCs Tracked</p>
          </div>
          <div className="text-center p-4 bg-muted rounded-lg">
            <AlertTriangle className="h-8 w-8 mx-auto mb-2 text-orange-600" />
            <p className="text-2xl font-bold text-foreground">{stats?.openOffenses || 0}</p>
            <p className="text-xs text-muted-foreground">Open Offenses</p>
          </div>
          <div className="text-center p-4 bg-muted rounded-lg">
            <Shield className="h-8 w-8 mx-auto mb-2 text-green-600" />
            <p className="text-2xl font-bold text-foreground">{stats?.resolvedOffenses || 0}</p>
            <p className="text-xs text-muted-foreground">Resolved</p>
          </div>
        </div>
        )}
      </CardContent>
    </Card>
  );
}

// Legacy Network Topology - Preserved but simplified
function NetworkTopologyView() {
  const networkNodes: any[] = [];

  const getNodeColor = (status: string) => {
    switch (status) {
      case 'critical': return 'bg-red-600';
      case 'warning': return 'bg-yellow-500';
      case 'secure': return 'bg-green-500';
      default: return 'bg-muted-foreground/70';
    }
  };

  const getNodeIcon = (type: string) => {
    switch (type) {
      case 'firewall': return Shield;
      case 'router': return Network;
      case 'server': return Globe;
      case 'workstation': return Eye;
      default: return Network;
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center space-x-2">
          <Network className="h-5 w-5 text-blue-600" />
          <span>Network Topology</span>
          <Badge variant="outline" className="text-xs">Live Status</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="h-64 bg-muted rounded-lg relative overflow-hidden">
          {/* Network connections */}
          <svg className="absolute inset-0 w-full h-full" style={{ zIndex: 1 }}>
            {/* Connection lines */}
            <line x1="50%" y1="20%" x2="50%" y2="40%" stroke="#6b7280" strokeWidth="2" strokeDasharray="5,5" />
            <line x1="50%" y1="40%" x2="30%" y2="70%" stroke="#6b7280" strokeWidth="2" strokeDasharray="5,5" />
            <line x1="50%" y1="40%" x2="70%" y2="70%" stroke="#6b7280" strokeWidth="2" strokeDasharray="5,5" />
            <line x1="30%" y1="70%" x2="10%" y2="90%" stroke="#6b7280" strokeWidth="2" strokeDasharray="5,5" />
            <line x1="70%" y1="70%" x2="90%" y2="90%" stroke="#6b7280" strokeWidth="2" strokeDasharray="5,5" />
          </svg>
          
          {/* Network nodes */}
          {networkNodes.map((node) => {
            const IconComponent = getNodeIcon(node.type);
            return (
              <div
                key={node.id}
                className="absolute transform -translate-x-1/2 -translate-y-1/2"
                style={{ left: `${node.x}%`, top: `${node.y}%`, zIndex: 2 }}
              >
                <div className={`w-8 h-8 rounded-full ${getNodeColor(node.status)} flex items-center justify-center relative`}>
                  <IconComponent className="h-4 w-4 text-zinc-50" />
                  {node.threats > 0 && (
                    <div className="absolute -top-1 -right-1 w-4 h-4 bg-destructive text-destructive-foreground text-xs rounded-full flex items-center justify-center animate-pulse">
                      {node.threats}
                    </div>
                  )}
                </div>
                <div className="absolute top-10 left-1/2 transform -translate-x-1/2 text-xs text-muted-foreground whitespace-nowrap">
                  {node.type}
                </div>
              </div>
            );
          })}
          
          {/* Status legend */}
          <div className="absolute bottom-2 left-2 space-y-1">
            <div className="flex items-center space-x-1">
              <div className="w-2 h-2 bg-red-600 rounded-full" />
              <span className="text-xs text-muted-foreground">Critical</span>
            </div>
            <div className="flex items-center space-x-1">
              <div className="w-2 h-2 bg-yellow-500 rounded-full" />
              <span className="text-xs text-muted-foreground">Warning</span>
            </div>
            <div className="flex items-center space-x-1">
              <div className="w-2 h-2 bg-green-500 rounded-full" />
              <span className="text-xs text-muted-foreground">Secure</span>
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// IOC (Indicators of Compromise) Tracker - Using Real API Data
function IOCTracker() {
  const { data: iocsData = [], isLoading } = useQuery({
    queryKey: ['/api/iocs'],
  });

  const iocs = Array.isArray(iocsData) ? iocsData.slice(0, 4).map((ioc: any) => ({
    id: ioc.id,
    type: ioc.type || 'Unknown',
    value: ioc.value || '',
    status: ioc.threatLevel === 'critical' || ioc.threatLevel === 'high' ? 'malicious' : 
            ioc.threatLevel === 'medium' ? 'suspicious' : 'unknown',
    confidence: ioc.confidence || 0,
    lastSeen: ioc.lastSeen ? formatTimeAgo(new Date(ioc.lastSeen)) : 'Unknown'
  })) : [];

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'malicious': return 'text-red-600 bg-red-50 dark:bg-red-900/20';
      case 'suspicious': return 'text-yellow-600 bg-yellow-50 dark:bg-yellow-900/20';
      default: return 'text-muted-foreground bg-muted';
    }
  };

  if (isLoading) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center space-x-2">
            <Target className="h-5 w-5 text-red-600" />
            <span>IOC Tracker</span>
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-center py-8 text-muted-foreground">Loading IOCs...</div>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center space-x-2">
          <Target className="h-5 w-5 text-red-600" />
          <span>IOC Tracker</span>
        </CardTitle>
      </CardHeader>
      <CardContent>
        {iocs.length === 0 ? (
          <div className="text-center py-8 text-muted-foreground">
            <Target className="h-8 w-8 mx-auto mb-2 opacity-50" />
            <p>No IOCs tracked yet</p>
          </div>
        ) : (
          <div className="space-y-2">
            {iocs.map((ioc: any) => (
              <div key={ioc.id} className="border border-border rounded-lg p-2">
                <div className="flex items-center justify-between">
                  <Badge className={getStatusColor(ioc.status)} variant="outline">
                    {ioc.type}
                  </Badge>
                  <span className="text-xs text-muted-foreground">{ioc.lastSeen}</span>
                </div>
                <div className="mt-1">
                  <p className="text-sm font-mono text-foreground truncate" title={ioc.value}>
                    {ioc.value}
                  </p>
                  <div className="flex items-center justify-between mt-1">
                    <div className="w-full bg-muted rounded-full h-1 mr-2">
                      <div 
                        className="bg-red-600 h-1 rounded-full transition-all duration-300" 
                        style={{ width: `${ioc.confidence}%` }}
                      />
                    </div>
                    <span className="text-xs text-muted-foreground whitespace-nowrap">{ioc.confidence}%</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// Helper function to format time ago
function formatTimeAgo(date: Date): string {
  const now = new Date();
  const diffMs = now.getTime() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);
  
  if (diffMins < 1) return 'Just now';
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  return `${diffDays}d ago`;
}

// Threat Intelligence Panel - Using Real MISP Data
function ThreatIntelligencePanel() {
  const { data: mispConfigs = [], isLoading } = useQuery({
    queryKey: ['/api/misp-configs'],
  });

  const intelligence = Array.isArray(mispConfigs) ? mispConfigs.slice(0, 3).map((config: any) => ({
    id: config.id,
    source: 'MISP',
    type: config.name || 'Threat Feed',
    severity: config.isActive ? 'high' : 'medium',
    description: config.description || `Connected to ${config.url}`
  })) : [];

  if (isLoading) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center space-x-2">
            <Brain className="h-5 w-5 text-purple-600" />
            <span>Threat Intel</span>
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-center py-8 text-muted-foreground">Loading threat intelligence...</div>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center space-x-2">
          <Brain className="h-5 w-5 text-purple-600" />
          <span>Threat Intel</span>
        </CardTitle>
      </CardHeader>
      <CardContent>
        {intelligence.length === 0 ? (
          <div className="text-center py-8 text-muted-foreground">
            <Brain className="h-8 w-8 mx-auto mb-2 opacity-50" />
            <p>No threat intel sources configured</p>
            <p className="text-xs mt-1">Add MISP feeds in IOC Management</p>
          </div>
        ) : (
          <div className="space-y-3">
            {intelligence.map((intel: any) => (
              <div key={intel.id} className="border border-border rounded-lg p-3">
                <div className="flex items-center justify-between mb-2">
                  <Badge variant="outline" className="text-xs">{intel.source}</Badge>
                  <Badge className={intel.severity === 'critical' ? 'bg-red-100 text-red-700' : 
                                  intel.severity === 'high' ? 'bg-orange-100 text-orange-700' : 
                                  'bg-yellow-100 text-yellow-700'}>
                    {intel.severity}
                  </Badge>
                </div>
                <h4 className="font-semibold text-sm text-foreground">{intel.type}</h4>
                <p className="text-xs text-muted-foreground mt-1">{intel.description}</p>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// Real-Time Alerts - Using Real Offense Data
function RealTimeAlerts() {
  const { data: offensesData = [], isLoading } = useQuery({
    queryKey: ['/api/offenses'],
  });

  const alerts = Array.isArray(offensesData) ? offensesData.slice(0, 4).map((offense: any) => ({
    id: offense.id,
    time: formatTime(offense.createdAt, { placeholder: 'Unknown', seconds: false }),
    message: offense.description || offense.name || 'Security alert detected',
    severity: offense.severity || 'medium'
  })) : [];

  if (isLoading) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center space-x-2">
            <AlertTriangle className="h-5 w-5 text-red-600" />
            <span>Live Alerts</span>
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="text-center py-8 text-muted-foreground">Loading alerts...</div>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center space-x-2">
          <AlertTriangle className="h-5 w-5 text-red-600" />
          <span>Live Alerts</span>
          {alerts.length > 0 && <div className="w-2 h-2 bg-red-500 rounded-full animate-pulse" />}
        </CardTitle>
      </CardHeader>
      <CardContent>
        {alerts.length === 0 ? (
          <div className="text-center py-8 text-muted-foreground">
            <Shield className="h-8 w-8 mx-auto mb-2 opacity-50" />
            <p>No active alerts</p>
            <p className="text-xs mt-1">System is monitoring</p>
          </div>
        ) : (
          <div className="space-y-2">
            {alerts.map((alert: any) => (
              <div key={alert.id} className="flex items-center space-x-2 p-2 hover:bg-muted rounded">
                <div className={`w-2 h-2 rounded-full ${
                  alert.severity === 'critical' ? 'bg-red-600' :
                  alert.severity === 'high' ? 'bg-orange-500' :
                  alert.severity === 'medium' ? 'bg-yellow-500' : 'bg-green-500'
                }`} />
                <div className="flex-1 min-w-0">
                  <p className="text-sm text-foreground truncate">{alert.message}</p>
                  <p className="text-xs text-muted-foreground">{alert.time}</p>
                </div>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// Threat Detail View Component
function ThreatDetailView({ threat }: { threat: ThreatEvent }) {
  const [activeTab, setActiveTab] = useState("overview");
  
  const copyToClipboard = (text: string) => {
    void copyText(text);
  };
  
  const getIOCIcon = (type: string) => {
    switch (type) {
      case 'IP': return <Network className="h-4 w-4" />;
      case 'Domain': case 'URL': return <ExternalLink className="h-4 w-4" />;
      case 'Hash': return <Hash className="h-4 w-4" />;
      case 'Email': return <Mail className="h-4 w-4" />;
      default: return <Database className="h-4 w-4" />;
    }
  };
  
  return (
    <div className="space-y-6">
      {/* Overview Section */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">Threat Overview</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="text-sm font-medium text-muted-foreground">Type</label>
                <p className="font-semibold">{threat.type}</p>
              </div>
              <div>
                <label className="text-sm font-medium text-muted-foreground">CVSS Score</label>
                <p className="font-semibold">{threat.cvss}/10</p>
              </div>
              <div>
                <label className="text-sm font-medium text-muted-foreground">Source IP</label>
                <p className="font-mono text-sm">{threat.source}</p>
              </div>
              <div>
                <label className="text-sm font-medium text-muted-foreground">Affected Assets</label>
                <p className="font-semibold">{threat.affectedAssets}</p>
              </div>
              <div>
                <label className="text-sm font-medium text-muted-foreground">Threat Actor</label>
                <p className="font-semibold">{threat.threatActor}</p>
              </div>
              <div>
                <label className="text-sm font-medium text-muted-foreground">Campaign</label>
                <p className="font-semibold">{threat.campaign}</p>
              </div>
            </div>
            <div>
              <label className="text-sm font-medium text-muted-foreground">Description</label>
              <p className="text-sm mt-1">{threat.description}</p>
            </div>
          </CardContent>
        </Card>
        
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">Geolocation & MISP</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              <div className="flex items-center space-x-2">
                <MapPin className="h-4 w-4 text-muted-foreground" />
                <span>{threat.geolocation.city}, {threat.geolocation.country}</span>
              </div>
              {threat.mispEvent && (
                <div className="mt-4 p-3 bg-purple-50 dark:bg-purple-900/20 rounded-lg">
                  <div className="flex items-center space-x-2 mb-2">
                    <Badge className="bg-purple-100 text-purple-700 dark:bg-purple-900/40">
                      MISP Event
                    </Badge>
                  </div>
                  <div className="text-sm space-y-1">
                    <p><strong>Event ID:</strong> {threat.mispEvent.id}</p>
                    <p><strong>Threat Level:</strong> {threat.mispEvent.threat_level}</p>
                    <div className="flex flex-wrap gap-1 mt-2">
                      {(threat.mispEvent.tags ?? []).map((tag, index) => (
                        <Badge key={tag ?? index} variant="outline" className="text-xs">
                          {tag}
                        </Badge>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      </div>
      
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid w-full grid-cols-3">
          <TabsTrigger value="overview">IOCs</TabsTrigger>
          <TabsTrigger value="techniques">Attack Techniques</TabsTrigger>
          <TabsTrigger value="actions">Response Actions</TabsTrigger>
        </TabsList>
        
        <TabsContent value="overview" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Indicators of Compromise ({threat.iocs.length})</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {threat.iocs.map((ioc, index) => (
                  <div key={ioc.value ?? index} className="flex items-center justify-between p-3 border rounded-lg">
                    <div className="flex items-center space-x-3">
                      {getIOCIcon(ioc.type)}
                      <div>
                        <div className="flex items-center space-x-2">
                          <Badge variant="outline">{ioc.type}</Badge>
                          <span className="font-mono text-sm">{ioc.value}</span>
                        </div>
                        <div className="text-xs text-muted-foreground mt-1">
                          Source: {ioc.source} | Confidence: {ioc.confidence}%
                          {ioc.malware_family && ` | Family: ${ioc.malware_family}`}
                        </div>
                      </div>
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      aria-label={`Copy IOC value ${ioc.value}`}
                      onClick={() => copyToClipboard(ioc.value)}
                    >
                      <Copy className="h-3 w-3" />
                    </Button>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
        
        <TabsContent value="techniques" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>MITRE ATT&CK Techniques</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {threat.attackTechniques.map((technique, index) => (
                  <div key={technique ?? index} className="flex items-center justify-between p-3 border rounded-lg">
                    <div>
                      <Badge variant="outline">{technique}</Badge>
                      <p className="text-sm text-muted-foreground mt-1">
                        MITRE ATT&CK Technique
                      </p>
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      aria-label={`View MITRE technique ${technique}`}
                      onClick={() => window.open(`https://attack.mitre.org/techniques/${technique}/`, '_blank')}
                    >
                      <ExternalLink className="h-3 w-3" />
                    </Button>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
        
        <TabsContent value="actions" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Recommended Response Actions</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                <div className="p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg">
                  <h4 className="font-semibold text-red-800 dark:text-red-200">Immediate Actions</h4>
                  <ul className="text-sm text-red-700 dark:text-red-300 mt-2 space-y-1">
                    <li>• Isolate affected systems from network</li>
                    <li>• Block source IP address at firewall</li>
                    <li>• Preserve system state for forensic analysis</li>
                  </ul>
                </div>
                <div className="p-3 bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 rounded-lg">
                  <h4 className="font-semibold text-yellow-800 dark:text-yellow-200">Investigation</h4>
                  <ul className="text-sm text-yellow-700 dark:text-yellow-300 mt-2 space-y-1">
                    <li>• Analyze network traffic for lateral movement</li>
                    <li>• Check for additional IOCs across environment</li>
                    <li>• Review authentication logs for compromised accounts</li>
                  </ul>
                </div>
                <div className="p-3 bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 rounded-lg">
                  <h4 className="font-semibold text-blue-800 dark:text-blue-200">Recovery</h4>
                  <ul className="text-sm text-blue-700 dark:text-blue-300 mt-2 space-y-1">
                    <li>• Update security signatures and rules</li>
                    <li>• Patch vulnerable systems</li>
                    <li>• Conduct threat hunting for similar indicators</li>
                  </ul>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

/** Tones for the System Status lights. "unknown" exists so a light is never
 *  green merely because we could not determine its state. */
type HealthTone = "good" | "warn" | "bad" | "unknown";

const HEALTH_ROW_CLASS: Record<HealthTone, string> = {
  good: "bg-green-50 dark:bg-green-900/20",
  warn: "bg-yellow-50 dark:bg-yellow-900/20",
  bad: "bg-red-50 dark:bg-red-900/20",
  unknown: "bg-muted/60",
};

const HEALTH_DOT_CLASS: Record<HealthTone, string> = {
  good: "bg-green-500",
  warn: "bg-yellow-500",
  bad: "bg-red-500",
  unknown: "bg-muted-foreground/50",
};

const DASHBOARD_QUICK_ACTION_ICON: Record<string, string> = { report: "📄", export: "📥", models: "⚙️" };

export default function Dashboard({ embedded = false }: { embedded?: boolean }) {
  const { user } = useAuth();
  const [, navigate] = useLocation();
  // Only the shortcuts this role's pages admit: Export Data and Configure
  // Models are admin pages, and an analyst pressing them got "Access Restricted".
  const { canAccess } = useRole();
  const quickActions = visibleQuickActions("dashboard", canAccess);
  const { data: metrics, isError: metricsError } = useQuery<SystemMetrics>({
    queryKey: ["/api/metrics"],
  });

  const { data: aiModels = [], isError: aiModelsError } = useQuery<AiModelStatus[]>({
    queryKey: ["/api/ai-models"],
  });

  // The System Status panel below used to be three <div>s with fixed colours:
  // Cloud Storage green, AI Models green, Processing Queue yellow — regardless
  // of what the server reported. AI Models sat green on installs with zero
  // configured models, and no condition could ever turn any light red. These
  // are the real counters behind those lights.
  const { data: systemStatus, isError: systemStatusError } = useQuery<{
    systemStatus?: string;
    aiModelsActive?: number;
    aiModelsReady?: number;
    aiModelsTotal?: number;
    ingestion?: { queueDepths?: Record<string, number>; totalDropped?: number; totalWritten?: number };
  }>({
    queryKey: ["/api/system-status"],
    refetchInterval: 30000,
  });

  // Fetch real dashboard statistics
  const { data: dashboardStats, isError: dashboardStatsError, isLoading: dashboardStatsLoading } = useQuery<DashboardStats>({
    queryKey: ["/api/dashboard-stats"],
    refetchInterval: 60000, // Refresh every 60 seconds
  });
  // True only during the first fetch (no data yet). Used to keep the severity /
  // threat-feed / network cards from flashing their "no threats — environment is
  // secure" empty states (which compute from an undefined `stats` → 0) before the
  // stats have arrived. Cached data persists across later refetches, so this is
  // false on refetches.
  const dashboardStatsPending = dashboardStatsLoading && !dashboardStats;

  // Rollup-backed Top Sources widget — sub-5ms response thanks to the
  // log_rollup_hourly pre-aggregation table.
  const { data: topSourcesResp, isError: topSourcesError } = useQuery<{ rows: Array<{ bucket: string; n: number }>; ms: number }>({
    queryKey: ["/api/dashboards/top?groupBy=source&windowHours=24&limit=10"],
    refetchInterval: 60000,
  });

  // HLL-backed distinct-count widgets — unique users + unique source IPs
  // over the last 24 hours, served from log_rollup_distinct_hourly. Sub-
  // 50ms response regardless of underlying event count.
  const { data: distinctUsersResp, isError: distinctUsersError } = useQuery<{ rows: Array<{ bucket: string; distinct_count: number }>; ms: number }>({
    queryKey: ["/api/dashboards/distinct?dimension=user&groupBy=source&windowHours=24"],
    refetchInterval: 60000,
  });
  const { data: distinctIpsResp, isError: distinctIpsError } = useQuery<{ rows: Array<{ bucket: string; distinct_count: number }>; ms: number }>({
    queryKey: ["/api/dashboards/distinct?dimension=source_ip&groupBy=source&windowHours=24"],
    refetchInterval: 60000,
  });

  const systemHealth = useMemo<Array<{ label: string; detail: string; tone: HealthTone }>>(() => {
    if (systemStatusError || !systemStatus) {
      return [
        { label: "API", detail: "Unreachable", tone: "bad" },
        { label: "AI Models", detail: "Unknown", tone: "unknown" },
        { label: "Ingest Queue", detail: "Unknown", tone: "unknown" },
      ];
    }

    const online = systemStatus.systemStatus === "online";
    // Reachable, not merely switched on: an enabled model at a dead endpoint is not green.
    const active = systemStatus.aiModelsReady ?? systemStatus.aiModelsActive ?? 0;
    const total = systemStatus.aiModelsTotal ?? 0;
    // Non-admins get no `ingestion` block at all (DEF-81-001). Falling through
    // to `?? {}` would render "Ingest Queue: Empty" in GREEN — a healthy-platform
    // claim derived from a field the server declined to send.
    const ingestionWithheld = (systemStatus as any).telemetryScope === "tenant";
    const ing = systemStatus.ingestion ?? {};
    const depth = Object.values(ing.queueDepths ?? {}).reduce<number>(
      (s, n) => s + (typeof n === "number" && Number.isFinite(n) ? n : 0),
      0,
    );
    const dropped = ing.totalDropped ?? 0;

    return [
      {
        label: "API",
        detail: online ? "Online" : "Degraded",
        tone: online ? "good" : "bad",
      },
      {
        label: "AI Models",
        // Zero configured models is a legitimate configuration, so it reads as
        // "not configured" rather than a failure — but it is never green.
        detail: total === 0 ? "Not configured" : `${active} of ${total} ready`,
        tone: total === 0 ? "unknown" : active > 0 ? "good" : "bad",
      },
      ingestionWithheld
        ? { label: "Ingest Queue", detail: "Requires administrator", tone: "unknown" as const }
        : {
            label: "Ingest Queue",
            detail: dropped > 0 ? `${formatNumber(dropped)} dropped` : depth > 0 ? `${formatNumber(depth)} queued` : "Empty",
            tone: dropped > 0 ? "bad" : depth > 10_000 ? "warn" : "good",
          },
    ];
  }, [systemStatus, systemStatusError]);

  // Chart data transforms, memoized so the chart components keep a stable data
  // identity between renders and only update when the stats refetch.
  const { clock } = useClockPreference();
  const threatTrendData = useMemo(
    () =>
      dashboardStats?.recentOffenses?.length
        ? dashboardStats.recentOffenses.map((offense: any) => ({
            date: formatTick(offense.createdAt, "day", { clock }),
            threats: 1,
            resolved: offense.status === 'resolved' || offense.status === 'closed' ? 1 : 0,
            pending: offense.status === 'open' || offense.status === 'investigating' ? 1 : 0
          }))
        : [],
    [dashboardStats, clock]
  );
  const threatRadarData = useMemo(
    () =>
      dashboardStats?.attackPatterns
        // Sort by count desc BEFORE slicing: attackPatterns comes from a GROUP BY
        // with no ORDER BY, so a bare slice(0,6) shows an ARBITRARY six categories
        // as the "top" threat vectors — on a tenant with many categories it can omit
        // the largest one entirely. Rank first, then take the top N.
        ? Object.entries(dashboardStats.attackPatterns)
            .sort((a, b) => (b[1] as number) - (a[1] as number))
            .slice(0, 6)
            .map(([category, count]) => ({
              category,
              current: count as number,
              previous: 0
            }))
        : [],
    [dashboardStats]
  );
  // The ACTIVE distribution (open / investigating). `severityDistribution` is
  // all time — every offense the tenant has ever had — and the tiles that
  // claim the present used to read it: the Critical tile, the Threat Level
  // gauge and this donut all counted offenses resolved months ago.
  const activeSeverity = dashboardStats?.activeSeverityDistribution;
  const severityDonutData = useMemo(
    () =>
      activeSeverity
        ? [
            { severity: "critical", count: activeSeverity.critical },
            { severity: "high", count: activeSeverity.high },
            { severity: "medium", count: activeSeverity.medium },
            { severity: "low", count: activeSeverity.low },
          ]
        : [],
    [activeSeverity]
  );
  const attackVectorData = useMemo(
    () =>
      dashboardStats?.attackPatterns
        // Same as threatRadarData: rank by count before taking the top 5, or the
        // "Top Attack Vectors" chart shows an arbitrary subset and can drop the
        // largest vector.
        ? Object.entries(dashboardStats.attackPatterns)
            .sort((a, b) => (b[1] as number) - (a[1] as number))
            .slice(0, 5)
            .map(([vector, count]) => ({
              vector,
              count: count as number,
              change: 0
            }))
        : [],
    [dashboardStats]
  );
  const threatTimelineEvents = useMemo(
    () =>
      dashboardStats?.recentOffenses
        ? dashboardStats.recentOffenses.slice(0, 5).map((offense: any, index: number) => ({
            id: offense.id?.toString() || index.toString(),
            timestamp: new Date(offense.createdAt),
            type: offense.category || 'alert',
            severity: offense.severity || 'medium',
            title: offense.name || 'Security Event',
            description: offense.description || 'Security event detected'
          }))
        : [],
    [dashboardStats]
  );

  // Only a dashboard-stats failure is fatal. /api/metrics is admin-only (global,
  // non-tenant-scoped platform metrics), so an analyst — who this page admits —
  // always gets a 403 there; making that fatal turned the whole dashboard into an
  // error box for every non-admin. The metric cards already fall back (metrics is
  // read with optional-chaining / ?? 0), so a metrics 403 just degrades gracefully.
  if (dashboardStatsError) return (
    <div className="p-6">
      <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
        Failed to load dashboard data. Please refresh the page.
      </div>
    </div>
  );

  return (
    <RoleGuard minimum="analyst" fallback="page">
    <div className="bg-background">
      {/* Header Navigation */}
      {!embedded && (<header className="bg-card shadow-sm border-b border-border">
        <div className="mx-auto px-6 py-4">
          <div className="flex flex-wrap items-center justify-between gap-y-2">
            <div className="flex items-center space-x-4 min-w-0">
              <Button variant="ghost" size="sm" className="mr-4" onClick={() => window.history.back()}>
                <ArrowLeft className="h-4 w-4 mr-2" />
                Back to Home
              </Button>
              <div className="flex items-center space-x-3 min-w-0">
                <div className="w-8 h-8 bg-primary rounded-lg flex items-center justify-center shrink-0">
                  <Brain className="text-primary-foreground text-sm" />
                </div>
                <h1 className="text-xl font-bold text-foreground truncate">Threat Analytics Dashboard</h1>
              </div>
            </div>
            <div className="flex items-center space-x-4">
              <ThemeToggle />
              <button onClick={() => navigate("/notifications")} className="p-2 text-muted-foreground hover:text-foreground" aria-label="Notifications">
                <Bell className="w-4 h-4" />
              </button>
              <div className="flex items-center space-x-2">
                <div className="w-8 h-8 bg-muted rounded-full flex items-center justify-center">
                  <User className="w-4 h-4 text-muted-foreground" />
                </div>
                <span className="text-sm font-medium text-foreground/80">
                  {/* Join only the present name parts — a template literal would
                      stringify a missing lastName as "null" (rendered "Admin null"). */}
                  {[ (user as any)?.firstName, (user as any)?.lastName ]
                    .filter(Boolean).join(' ') || (user as any)?.email || 'User'}
                </span>
              </div>
            </div>
          </div>
        </div>
      </header>)}

      <div className="flex flex-col lg:flex-row">
        {/* Sidebar — stacks above the main content below lg so it doesn't force
            horizontal overflow alongside the global app sidebar on small screens. */}
        <aside className="w-full lg:w-64 shrink-0 bg-card shadow-sm lg:h-screen lg:sticky lg:top-0 border-b lg:border-b-0 lg:border-r border-border">
          <div className="p-6">
            <div className="space-y-6">
              {/* File Upload Section */}
              <div>
                <h3 className="text-sm font-semibold text-foreground mb-3">Security Log Upload</h3>
                <FileUpload />
              </div>

              {/* Processing Status */}
              <div>
                <h3 className="text-sm font-semibold text-foreground mb-3">System Status</h3>
                <div className="space-y-2">
                  {systemHealth.map((item) => (
                    <div
                      key={item.label}
                      className={`flex items-center justify-between gap-2 p-2 rounded ${HEALTH_ROW_CLASS[item.tone]}`}
                      data-testid={`system-status-${item.label.toLowerCase().replace(/\s+/g, "-")}`}
                    >
                      <span className="text-sm text-foreground/80">{item.label}</span>
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="text-xs text-muted-foreground truncate" title={item.detail}>
                          {item.detail}
                        </span>
                        <span className={`w-2 h-2 shrink-0 rounded-full ${HEALTH_DOT_CLASS[item.tone]}`}></span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Quick Actions */}
              <div>
                <h3 className="text-sm font-semibold text-foreground mb-3">Quick Actions</h3>
                <div className="space-y-2">
                  {quickActions.map((a) => (
                    <button
                      key={a.id}
                      className="w-full text-left p-2 text-sm text-foreground/80 hover:bg-muted rounded"
                      onClick={() => navigate(a.href)}
                      data-testid={`quick-action-${a.id}`}
                    >
                      {DASHBOARD_QUICK_ACTION_ICON[a.id]} {a.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </aside>

        {/* Main Content Area */}
        <main className="flex-1">
          <PageContainer wide>
          {/* Readiness: shown only while a required setup check is unverified
              (a real source, a tested alert channel, a completed backup,
              admin MFA). Measured server-side; never green for "configured". */}
          <ReadinessCard hideWhenReady className="mb-6" />
          {/* Top Metrics Row */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-6">
            <MetricsCard
              title="Offenses"
              value={formatNumber((dashboardStats?.totalOffenses ?? 0))}
              subtitle={`${dashboardStats?.openOffenses ?? 0} open · ${dashboardStats?.resolvedOffenses ?? 0} resolved`}
              icon="🚨"
            />
            <MetricsCard
              title="Logs Processed"
              value={metricsError
                ? "—"
                : formatNumber((((metrics as any)?.totalWritten ?? (metrics as any)?.logsProcessed ?? 0) as number))}
              subtitle={metricsError
                ? "platform metrics are admin-only"
                : (metrics as any)?.eps != null
                  ? `${formatNumber(Math.round(((metrics as any).eps) as number))} events/sec`
                  : "total processed"}
              icon="📄"
            />
            <MetricsCard
              title="Active IOCs"
              value={formatNumber((dashboardStats?.iocsCount ?? 0))}
              subtitle="threat indicators"
              icon="🛡️"
            />
            <MetricsCard
              title="Critical Offenses"
              value={formatNumber((activeSeverity?.critical ?? 0))}
              subtitle={`${activeSeverity?.high ?? 0} high · active (open / investigating)`}
              icon="⚠️"
            />
          </div>

          {/* AI Models Dashboard Row */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
            {aiModels.map((model) => (
              <AIModelCard key={model.id} model={model} />
            ))}
          </div>

          {/* Cost Reduction Analytics & Processing Pipeline */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
            <CostReductionChart />
            <ProcessingPipeline />
          </div>

          {/* Enhanced Analytics Section */}
          <div className="mb-8">
            <div className="flex items-center space-x-2 mb-6">
              <BarChart3 className="h-6 w-6 text-cyan-600" />
              <h2 className="text-xl font-bold text-foreground">Advanced Threat Analytics</h2>
              <Badge className="bg-cyan-100 text-cyan-700 dark:bg-cyan-900/20 dark:text-cyan-300">Enhanced</Badge>
            </div>
            
            {/* Security Score Gauges - Using Real Data */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-6 mb-6">
              <Card>
                <CardContent className="pt-6">
                  <SecurityGauge
                    value={dashboardStats ? Math.max(0, 100 - (dashboardStats.openOffenses * 2)) : 0}
                    title="Security Score"
                    subtitle="100 − 2 per active offense"
                    thresholds={{ low: 40, medium: 60, high: 80 }}
                  />
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6">
                  <SecurityGauge
                    value={activeSeverity ?
                      Math.min(100, (activeSeverity.critical * 25) +
                      (activeSeverity.high * 15) +
                      (activeSeverity.medium * 5)) : 0
                    }
                    title="Threat Level"
                    subtitle="Current risk · active offenses"
                    thresholds={{ low: 30, medium: 50, high: 70 }}
                  />
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6">
                  <SecurityGauge 
                    value={aiModels.filter(m => m.status === 'active').length > 0 ? 
                      Math.min(100, aiModels.filter(m => m.status === 'active').length * 25) : 0
                    } 
                    title="AI Coverage" 
                    subtitle="Active models"
                    thresholds={{ low: 25, medium: 50, high: 75 }}
                  />
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6">
                  <SecurityGauge 
                    value={dashboardStats ? 
                      Math.min(100, Math.round((dashboardStats.resolvedOffenses / Math.max(dashboardStats.totalOffenses, 1)) * 100)) : 0
                    } 
                    title="Resolution Rate" 
                    subtitle="% resolved"
                    thresholds={{ low: 30, medium: 60, high: 80 }}
                  />
                </CardContent>
              </Card>
            </div>

            {/* Trend Chart and Radar */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
              <ThreatTrendChart
                data={threatTrendData}
                title="Recent Threat Activity"
                height={280}
              />
              <ThreatRadarChart
                data={threatRadarData}
                title="Threat Category Comparison"
              />
            </div>

            {/* Heatmap and Distribution */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
              <div className="lg:col-span-2">
                <ThreatHeatmap
                  data={dashboardStats?.heatmapData ?? []}
                  title="Weekly Threat Activity Heatmap"
                />
              </div>
              <SeverityDonut
                data={severityDonutData}
                title="Active Offenses by Severity (open / investigating)"
              />
            </div>

            {/* Attack Vectors and Timeline - Using Real Data */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <AttackVectorChart
                data={attackVectorData}
                title="Top Attack Vectors"
              />
              <ThreatTimeline
                events={threatTimelineEvents}
                title="Recent Threat Timeline"
                maxItems={5}
              />
            </div>
          </div>

          {/* Real-Time Threat Visualization Dashboard */}
          <div className="mb-8">
            <div className="flex items-center space-x-2 mb-6">
              <Globe className="h-6 w-6 text-red-600" />
              <h2 className="text-xl font-bold text-foreground">Real-Time Threat Intelligence</h2>
              <Badge className="bg-red-100 text-red-700 dark:bg-red-900/20 dark:text-red-300">LIVE</Badge>
            </div>
            
            {/* Top Row - Severity Distribution and Live Feed */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
              <SeverityDistributionCard stats={dashboardStats} loading={dashboardStatsPending} />
              <LiveThreatFeed stats={dashboardStats} loading={dashboardStatsPending} />
            </div>
            
            {/* Middle Row - Attack Patterns and System Overview */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
              <AttackPatternChart stats={dashboardStats} />
              <NetworkStatusCard stats={dashboardStats} loading={dashboardStatsPending} />
            </div>
            
            {/* Bottom Row - IOC Tracking and Threat Intelligence */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <IOCTracker />
              <ThreatIntelligencePanel />
              <RealTimeAlerts />
            </div>

            {/* Rollup-backed analytics widgets (sub-5ms / sub-50ms responses) */}
            <div className="mt-6 grid grid-cols-1 lg:grid-cols-3 gap-6">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Globe className="h-5 w-5 text-blue-600" />
                    <span>Top Sources (24h)</span>
                    {topSourcesResp?.ms !== undefined && (
                      <Badge variant="outline" className="text-xs">{topSourcesResp.ms}ms</Badge>
                    )}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {topSourcesError ? (
                    <div className="text-sm text-muted-foreground">Rollup unavailable — the query failed; it will retry on the next refresh.</div>
                  ) : !topSourcesResp ? (
                    <div className="flex items-center gap-2 text-sm text-muted-foreground">
                      <Loader2 className="h-4 w-4 animate-spin" /> Loading rollup…
                    </div>
                  ) : topSourcesResp.rows.length === 0 ? (
                    <div className="text-sm text-muted-foreground space-y-1">
                      <p>No events ingested yet today.</p>
                      <p className="text-xs">Send a log to <code className="font-mono bg-muted px-1 rounded">/api/logs/ingest</code> and this widget populates within 60 seconds.</p>
                    </div>
                  ) : (
                    <ul className="space-y-2">
                      {topSourcesResp.rows.slice(0, 10).map((r, i) => {
                        const max = Math.max(...topSourcesResp.rows.map(x => x.n));
                        const pct = max > 0 ? (r.n / max) * 100 : 0;
                        return (
                          <li key={i} className="flex items-center gap-3">
                            <span className="w-28 truncate text-sm text-foreground/80">{r.bucket}</span>
                            <div className="flex-1 bg-muted rounded h-2 overflow-hidden">
                              <div className="bg-blue-500 h-full" style={{ width: `${pct}%` }} />
                            </div>
                            <span className="w-12 text-right text-sm font-mono text-muted-foreground">{formatNumber(r.n)}</span>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </CardContent>
              </Card>

              {/* HLL: unique users by source over 24h */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Brain className="h-5 w-5 text-purple-600" />
                    <span>Unique Users (24h)</span>
                    {distinctUsersResp?.ms !== undefined && (
                      <Badge variant="outline" className="text-xs">{distinctUsersResp.ms}ms · HLL</Badge>
                    )}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {distinctUsersError ? (
                    <div className="text-sm text-muted-foreground">Rollup unavailable — the query failed; it will retry on the next refresh.</div>
                  ) : !distinctUsersResp ? (
                    <div className="flex items-center gap-2 text-sm text-muted-foreground">
                      <Loader2 className="h-4 w-4 animate-spin" /> Loading HLL sketch…
                    </div>
                  ) : distinctUsersResp.rows.length === 0 ? (
                    <div className="text-sm text-muted-foreground space-y-1">
                      <p>No distinct-user data yet.</p>
                      <p className="text-xs">Sketches refresh from new events every 60 seconds.</p>
                    </div>
                  ) : (
                    <ul className="space-y-2">
                      {distinctUsersResp.rows.slice(0, 10).map((r, i) => {
                        const max = Math.max(...distinctUsersResp.rows.map(x => x.distinct_count));
                        const pct = max > 0 ? (r.distinct_count / max) * 100 : 0;
                        return (
                          <li key={i} className="flex items-center gap-3">
                            <span className="w-28 truncate text-sm text-foreground/80">{r.bucket}</span>
                            <div className="flex-1 bg-muted rounded h-2 overflow-hidden">
                              <div className="bg-purple-500 h-full" style={{ width: `${pct}%` }} />
                            </div>
                            <span className="w-12 text-right text-sm font-mono text-muted-foreground">~{formatNumber(r.distinct_count)}</span>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </CardContent>
              </Card>

              {/* HLL: unique source IPs by source over 24h */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Shield className="h-5 w-5 text-emerald-600" />
                    <span>Unique Source IPs (24h)</span>
                    {distinctIpsResp?.ms !== undefined && (
                      <Badge variant="outline" className="text-xs">{distinctIpsResp.ms}ms · HLL</Badge>
                    )}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {distinctIpsError ? (
                    <div className="text-sm text-muted-foreground">Rollup unavailable — the query failed; it will retry on the next refresh.</div>
                  ) : !distinctIpsResp ? (
                    <div className="flex items-center gap-2 text-sm text-muted-foreground">
                      <Loader2 className="h-4 w-4 animate-spin" /> Loading HLL sketch…
                    </div>
                  ) : distinctIpsResp.rows.length === 0 ? (
                    <div className="text-sm text-muted-foreground space-y-1">
                      <p>No distinct-IP data yet.</p>
                      <p className="text-xs">Sketches refresh from new events every 60 seconds.</p>
                    </div>
                  ) : (
                    <ul className="space-y-2">
                      {distinctIpsResp.rows.slice(0, 10).map((r, i) => {
                        const max = Math.max(...distinctIpsResp.rows.map(x => x.distinct_count));
                        const pct = max > 0 ? (r.distinct_count / max) * 100 : 0;
                        return (
                          <li key={i} className="flex items-center gap-3">
                            <span className="w-28 truncate text-sm text-foreground/80">{r.bucket}</span>
                            <div className="flex-1 bg-muted rounded h-2 overflow-hidden">
                              <div className="bg-emerald-500 h-full" style={{ width: `${pct}%` }} />
                            </div>
                            <span className="w-12 text-right text-sm font-mono text-muted-foreground">~{formatNumber(r.distinct_count)}</span>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </CardContent>
              </Card>
            </div>
          </div>

          {/* Recent Insights & Report Generation */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2">
              <InsightsPanel />
            </div>
            <ReportGenerator />
          </div>
          </PageContainer>
        </main>
      </div>
    </div>
    </RoleGuard>
  );
}
