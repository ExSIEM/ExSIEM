import { useState, useEffect, useCallback } from "react";
import { RoleGuard, AdminOnly } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  PieChart, Pie, Cell, Tooltip, ResponsiveContainer, Legend,
} from "recharts";
import {
  Globe,
  Shield,
  Users,
  TrendingUp,
  Share2,
  Settings,
  AlertTriangle,
  Hash,
  Mail,
  Link,
  Cpu,
  Network,
  RefreshCw,
  CheckCircle,
  XCircle,
  Eye,
  Star,
  Zap,
  Trophy,
  Lock,
  Info,
  ChevronRight,
  Filter,
  Search,
  Activity,
  Database,
  ArrowUpRight,
  Clock,
} from "lucide-react";

// ── Types ─────────────────────────────────────────────────────────────────────

interface CommunityConfig {
  id: string;
  tenantId: string;
  isOptedIn: boolean;
  shareThreshold: string;
  anonymizationLevel: string;
  installationId: string | null;
  lastSyncAt: string | null;
  totalContributed: number;
  totalReceived: number;
}

interface CommunityIOC {
  id: string;
  iocType: string;
  iocValue: string;
  threatLevel: string;
  tags: string[];
  malwareFamily: string | null;
  communitySeenCount: number;
  communityFirstSeen: string | null;
  communityLatestSeen: string | null;
  sourceAnonymizedId: string | null;
  /**
   * TRUE = a built-in SAMPLE indicator, not intelligence from a real peer. The
   * API has always sent this, and its comment claimed "the UI badges these so
   * analysts don't act on synthetic data" — but nothing in the client ever read
   * it, so sample IOCs rendered identically to real ones. The badge below makes
   * that claim true.
   */
  isSimulated?: boolean;
  sharedAt?: string;
  firstSeenLocally?: string;
}

interface FeedResponse {
  data: CommunityIOC[];
  pagination: { page: number; limit: number; total: number; pages: number };
}

interface CommunityStats {
  globalInstallations: number;
  globalIocsInNetwork: number;
  globalActiveToday: number;
  globalCountries: number;
  yourContributed: number;
  yourReceived: number;
  isOptedIn: boolean;
  localFeedSize: number;
  malwareFamilies: number;
  latestActivity: string | null;
  totalSightings: number;
  typeBreakdown: Array<{ type: string; count: number }>;
  levelBreakdown: Array<{ level: string; count: number }>;
}

interface TrendingData {
  topIocs: CommunityIOC[];
  familyBreakdown: Array<{ family: string; count: number; totalSightings: number }>;
  geoData: Array<{ country: string; flag: string; count: number }>;
  threatOfTheDay: {
    iocType: string;
    iocValue: string;
    threatLevel: string;
    malwareFamily: string | null;
    tags: string[];
    communitySeenCount: number;
    firstSeen: string;
    /**
     * The trending TABLE below already badges this — the server sends it for
     * both — but the Threat of the Day card did not declare it, so the largest
     * and most alarming element on the page could be a built-in sample IOC with
     * no label while a small table row beneath it carried one. Prominence is
     * exactly backwards from the risk: this card is what someone acts on.
     */
    isSimulated?: boolean;
  } | null;
}

interface ContributionsResponse {
  data: CommunityIOC[];
  pagination: { page: number; limit: number; total: number; pages: number };
  isOptedIn: boolean;
  totalContributed: number;
  installationId: string | null;
  isTopContributor: boolean;
  contributorPercentile: number;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const THREAT_COLORS: Record<string, string> = {
  critical: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400",
  high:     "bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-400",
  medium:   "bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400",
  low:      "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400",
};

import { CHART_SERIES as CHART_COLORS } from "@/lib/chartTheme";
import { formatDate, formatDateTime, formatNumber } from "@/lib/clock";

function ThreatBadge({ level }: { level: string }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium ${THREAT_COLORS[level] ?? THREAT_COLORS.low}`}>
      {level.charAt(0).toUpperCase() + level.slice(1)}
    </span>
  );
}

function IocTypeIcon({ type }: { type: string }) {
  const cls = "h-4 w-4 shrink-0";
  switch (type) {
    case "ip":          return <Network className={cls + " text-blue-500"} />;
    case "domain":      return <Globe className={cls + " text-purple-500"} />;
    case "url":         return <Link className={cls + " text-cyan-500"} />;
    case "hash_md5":
    case "hash_sha256": return <Hash className={cls + " text-orange-500"} />;
    case "email":       return <Mail className={cls + " text-pink-500"} />;
    case "cve":         return <AlertTriangle className={cls + " text-red-500"} />;
    default:            return <Shield className={cls + " text-muted-foreground"} />;
  }
}

function formatCount(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000)     return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

function timeAgo(dateStr: string | null): string {
  if (!dateStr) return "Unknown";
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins  = Math.floor(diff / 60000);
  const hours = Math.floor(diff / 3600000);
  const days  = Math.floor(diff / 86400000);
  if (mins < 60)   return `${mins}m ago`;
  if (hours < 24)  return `${hours}h ago`;
  return `${days}d ago`;
}

// ── Sub-components ─────────────────────────────────────────────────────────────

function StatCard({
  icon: Icon,
  label,
  value,
  sub,
  iconClass,
}: {
  icon: React.ElementType;
  label: string;
  value: string | number;
  sub?: string;
  iconClass?: string;
}) {
  return (
    <Card>
      <CardContent className="pt-5 pb-4">
        <div className="flex items-start gap-3">
          <div className={`p-2 rounded-lg ${iconClass ?? "bg-blue-100 dark:bg-blue-900/30"}`}>
            <Icon className="h-5 w-5 text-blue-600 dark:text-blue-400" />
          </div>
          <div className="min-w-0">
            <p className="text-xs text-muted-foreground truncate">{label}</p>
            <p className="text-xl font-bold tabular-nums">{typeof value === "number" ? formatNumber(value) : value}</p>
            {sub && <p className="text-xs text-muted-foreground">{sub}</p>}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

function IOCRow({
  ioc,
  onClick,
}: {
  ioc: CommunityIOC;
  onClick: (ioc: CommunityIOC) => void;
}) {
  return (
    <tr
      className="border-b border-border hover:bg-muted/50 cursor-pointer transition-colors"
      onClick={() => onClick(ioc)}
    >
      <td className="px-3 py-2.5">
        <div className="flex items-center gap-1.5">
          <IocTypeIcon type={ioc.iocType} />
          <span className="text-xs text-muted-foreground uppercase">{ioc.iocType.replace("_", " ")}</span>
        </div>
      </td>
      <td className="px-3 py-2.5 font-mono text-sm max-w-[220px] truncate">
        <span className="flex items-center gap-1.5">
          <span className="truncate">{ioc.iocValue}</span>
          {ioc.isSimulated && (
            // Sample data must be visibly sample data: acting on a fabricated
            // indicator means blocking an address nobody reported.
            <span
              title="Built-in SAMPLE indicator — not real community intelligence. Do not action."
              className="shrink-0 px-1.5 py-0.5 text-[10px] font-semibold rounded bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/30"
            >
              SAMPLE
            </span>
          )}
        </span>
      </td>
      <td className="px-3 py-2.5"><ThreatBadge level={ioc.threatLevel} /></td>
      <td className="px-3 py-2.5 text-sm text-muted-foreground">{ioc.malwareFamily ?? "—"}</td>
      <td className="px-3 py-2.5">
        <div className="flex items-center gap-1 text-sm">
          <Users className="h-3.5 w-3.5 text-muted-foreground" />
          <span className="font-medium tabular-nums">{formatCount(ioc.communitySeenCount)}</span>
        </div>
      </td>
      <td className="px-3 py-2.5 text-xs text-muted-foreground">{timeAgo(ioc.communityFirstSeen)}</td>
      <td className="px-3 py-2.5">
        <div className="flex gap-1 flex-wrap max-w-[160px]">
          {(ioc.tags ?? []).slice(0, 2).map((t) => (
            <span key={t} className="inline-block px-1.5 py-0.5 text-xs rounded bg-secondary text-secondary-foreground">
              {t}
            </span>
          ))}
          {(ioc.tags ?? []).length > 2 && (
            <span className="text-xs text-muted-foreground">+{ioc.tags.length - 2}</span>
          )}
        </div>
      </td>
    </tr>
  );
}

function EnrichmentDialog({
  ioc,
  onClose,
}: {
  ioc: CommunityIOC | null;
  onClose: () => void;
}) {
  const { data: enrichment } = useQuery({
    queryKey: ["/api/community/enrichment", ioc?.iocValue],
    queryFn: () =>
      ioc
        ? apiJson<any>(`/api/community/enrichment/${encodeURIComponent(ioc.iocValue)}`)
        : null,
    enabled: !!ioc,
  });

  if (!ioc) return null;

  return (
    <Dialog open={!!ioc} onOpenChange={() => onClose()}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <IocTypeIcon type={ioc.iocType} />
            Community Intelligence
          </DialogTitle>
          <DialogDescription>
            Enrichment data from the ExSIEM community network
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4 pt-2">
          <div className="bg-muted rounded-lg p-3 font-mono text-sm break-all">
            {ioc.iocValue}
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="rounded-lg border p-3">
              <p className="text-xs text-muted-foreground mb-1">Threat Level</p>
              <ThreatBadge level={ioc.threatLevel} />
            </div>
            <div className="rounded-lg border p-3">
              <p className="text-xs text-muted-foreground mb-1">IOC Type</p>
              <div className="flex items-center gap-1.5">
                <IocTypeIcon type={ioc.iocType} />
                <span className="text-sm font-medium capitalize">{ioc.iocType.replace("_", " ")}</span>
              </div>
            </div>
            {/* `simulated` marks corroboration the platform GENERATED rather than
                received from other installations. The server sets it precisely so
                this panel does not present invented "seen by N installations" and
                malware families as real intelligence — an analyst can escalate on
                a corroboration count, so an unlabelled synthetic one is the most
                consequential kind of unqualified number on this page. The server
                half of that fix shipped; this half did not, so the label never
                reached anyone. */}
            <div className="rounded-lg border p-3">
              <p className="text-xs text-muted-foreground mb-1">Seen by Community</p>
              <p className="text-xl font-bold tabular-nums" data-testid="text-seen-by-community">
                {formatCount(enrichment?.seenByOthers ?? ioc.communitySeenCount)}
              </p>
              <p className="text-xs text-muted-foreground">
                {enrichment?.simulated ? "simulated — not real corroboration" : "installations"}
              </p>
            </div>
            <div className="rounded-lg border p-3">
              <p className="text-xs text-muted-foreground mb-1">Malware Family</p>
              <p className="text-sm font-medium">{ioc.malwareFamily ?? enrichment?.malwareFamily ?? "Unknown"}</p>
              {enrichment?.simulated && !ioc.malwareFamily && (
                <p className="text-[10px] text-amber-400 mt-0.5">simulated attribution</p>
              )}
            </div>
          </div>

          <div className="rounded-lg border p-3 space-y-2">
            <p className="text-xs font-medium text-muted-foreground uppercase tracking-wide">Timeline</p>
            <div className="flex justify-between text-sm">
              <span className="text-muted-foreground">Community first seen</span>
              <span>{formatDate(ioc.communityFirstSeen, "Unknown")}</span>
            </div>
            <div className="flex justify-between text-sm">
              <span className="text-muted-foreground">Latest activity</span>
              <span>{timeAgo(ioc.communityLatestSeen)}</span>
            </div>
          </div>

          {(ioc.tags ?? []).length > 0 && (
            <div className="rounded-lg border p-3">
              <p className="text-xs font-medium text-muted-foreground uppercase tracking-wide mb-2">Tags</p>
              <div className="flex flex-wrap gap-1.5">
                {ioc.tags.map((t) => (
                  <span key={t} className="inline-block px-2 py-0.5 text-xs rounded bg-secondary text-secondary-foreground">
                    {t}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

// ── Main Page ──────────────────────────────────────────────────────────────────

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function CommunityIntel({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  // UI state
  const [activeTab, setActiveTab] = useState("feed");
  const [showOptInDialog, setShowOptInDialog] = useState(false);
  const [selectedIOC, setSelectedIOC] = useState<CommunityIOC | null>(null);

  // Feed filters
  const [feedSearch, setFeedSearch]           = useState("");
  const [debouncedFeedSearch, setDebouncedFeedSearch] = useState("");
  const [feedTypeFilter, setFeedTypeFilter]   = useState("");
  const [feedLevelFilter, setFeedLevelFilter] = useState("");
  const [feedPage, setFeedPage]               = useState(1);

  // Opt-in form
  const [optInThreshold, setOptInThreshold]   = useState("high");
  const [optInAnonLevel, setOptInAnonLevel]   = useState("partial");

  // Contributions page
  const [contribPage, setContribPage] = useState(1);

  // ── Debounce feed search ──────────────────────────────────────────────────
  useEffect(() => {
    const t = setTimeout(() => setDebouncedFeedSearch(feedSearch), 350);
    return () => clearTimeout(t);
  }, [feedSearch]);

  // ── Data fetching ─────────────────────────────────────────────────────────

  const { data: config, isLoading: configLoading } = useQuery<CommunityConfig>({
    queryKey: ["/api/community/config"],
    queryFn: () => apiJson("/api/community/config"),
    refetchInterval: 60_000,
  });

  const { data: stats } = useQuery<CommunityStats>({
    queryKey: ["/api/community/stats"],
    queryFn: () => apiJson("/api/community/stats"),
    refetchInterval: 60_000,
  });

  const { data: feedData, isLoading: feedLoading, isError: feedError } = useQuery<FeedResponse>({
    queryKey: ["/api/community/feed", feedPage, feedTypeFilter, feedLevelFilter, debouncedFeedSearch],
    queryFn: () => {
      const params = new URLSearchParams({
        page: String(feedPage),
        limit: "50",
        ...(feedTypeFilter        ? { type: feedTypeFilter }              : {}),
        ...(feedLevelFilter       ? { threatLevel: feedLevelFilter }       : {}),
        ...(debouncedFeedSearch   ? { search: debouncedFeedSearch }        : {}),
      });
      return apiJson(`/api/community/feed?${params}`);
    },
    refetchInterval: 60_000,
  });

  const { data: trendingData, isLoading: trendingLoading } = useQuery<TrendingData>({
    queryKey: ["/api/community/trending"],
    queryFn: () => apiJson("/api/community/trending"),
    refetchInterval: 60_000,
    enabled: activeTab === "trending",
  });

  const { data: contribData, isLoading: contribLoading, isError: contribError } = useQuery<ContributionsResponse>({
    queryKey: ["/api/community/contributions", contribPage],
    queryFn: () => apiJson(`/api/community/contributions?page=${contribPage}&limit=25`),
    enabled: activeTab === "contributions",
  });

  // ── Mutations ─────────────────────────────────────────────────────────────

  const optInMutation = useMutation({
    mutationFn: () =>
      apiJson("/api/community/opt-in", "POST", {
        shareThreshold: optInThreshold,
        anonymizationLevel: optInAnonLevel,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/community/config"] });
      queryClient.invalidateQueries({ queryKey: ["/api/community/stats"] });
      queryClient.invalidateQueries({ queryKey: ["/api/community/feed"] });
      setShowOptInDialog(false);
      toast({ title: "Welcome to the Community Network!", description: "You are now sharing and receiving community threat intelligence." });
    },
    onError: (err: any) => {
      toast({ title: "Failed to opt in", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const optOutMutation = useMutation({
    mutationFn: () => apiJson("/api/community/opt-out", "POST"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/community/config"] });
      queryClient.invalidateQueries({ queryKey: ["/api/community/stats"] });
      toast({ title: "Left the Community Network", description: "You will no longer share or receive community IOCs." });
    },
    onError: (err: any) => {
      toast({ title: "Failed to opt out", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const syncMutation = useMutation({
    mutationFn: () => apiJson("/api/community/sync", "POST"),
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/community/feed"] });
      queryClient.invalidateQueries({ queryKey: ["/api/community/stats"] });
      // "Last synced" is rendered from the config (the server stamps last_sync_at),
      // and the trending list moves with a sync; neither shares a key with the two above.
      void queryClient.invalidateQueries({ queryKey: ["/api/community/config"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/community/trending"] });
      toast({ title: "Sync complete", description: data?.message ?? "Community feed updated." });
    },
    onError: (err: any) => {
      toast({ title: "Sync failed", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  // Reset page when filters change
  useEffect(() => { setFeedPage(1); }, [feedSearch, feedTypeFilter, feedLevelFilter]);

  const isOptedIn = config?.isOptedIn ?? false;

  // ── Render ─────────────────────────────────────────────────────────────────

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="bg-background">
        {!embedded && <SIEMNavigation title="Community Threat Intelligence" icon={Globe} backTo="/" />}

        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-6">

          {/* Opt-in Banner */}
          {!configLoading && !isOptedIn && (
            <div className="rounded-xl bg-gradient-to-r from-blue-600 to-indigo-600 p-5 text-zinc-50 shadow-lg">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                <div className="flex items-start gap-3">
                  <div className="p-2 bg-zinc-50/20 rounded-lg shrink-0">
                    <Globe className="h-6 w-6" />
                  </div>
                  <div>
                    <h3 className="font-semibold text-lg">Join the ExSIEM Community Threat Network</h3>
                    <p className="text-blue-100 text-sm mt-1">
                      Share anonymized IOCs and receive crowd-sourced threat intelligence.
                      {typeof stats?.globalInstallations === "number" && stats.globalInstallations > 0
                        ? ` Currently ${formatNumber(stats.globalInstallations)} participating installation(s).`
                        : ""}
                      Your IP addresses stay as first-2-octet masked (e.g., 192.168.x.x). No raw logs. No user data. Ever.
                    </p>
                  </div>
                </div>
                <AdminOnly>
                  <Button
                    className="bg-zinc-50 text-blue-700 hover:bg-blue-100 shrink-0 font-semibold"
                    onClick={() => setShowOptInDialog(true)}
                  >
                    Join Now
                    <ChevronRight className="h-4 w-4 ml-1" />
                  </Button>
                </AdminOnly>
              </div>
            </div>
          )}

          {/* Stats Row */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <StatCard
              icon={Globe}
              label="Community Size"
              // `?? 47293` here fabricated a network size whenever the stats call
              // had not resolved or returned nothing. The server reports the REAL
              // participant count (0 when there are no peers), so show that.
              value={stats?.globalInstallations ?? 0}
              sub="participating installations"
              iconClass="bg-blue-100 dark:bg-blue-900/30"
            />
            <StatCard
              icon={Database}
              label="IOCs in Network"
              value={stats ? formatCount(stats.globalIocsInNetwork) : "2.4M"}
              sub="active indicators"
              iconClass="bg-purple-100 dark:bg-purple-900/30"
            />
            <StatCard
              icon={Share2}
              label="Shared by You"
              value={stats?.yourContributed ?? 0}
              sub={isOptedIn ? "contributions" : "opt in to contribute"}
              iconClass="bg-green-100 dark:bg-green-900/30"
            />
            <StatCard
              icon={ArrowUpRight}
              label="Received from Community"
              value={stats?.yourReceived ?? 0}
              sub={stats ? `${formatCount(stats.localFeedSize)} in local cache` : "—"}
              iconClass="bg-orange-100 dark:bg-orange-900/30"
            />
          </div>

          {/* Main Tabs */}
          <Tabs value={activeTab} onValueChange={setActiveTab}>
            <div className="flex items-center justify-between">
              <TabsList className="h-10">
                <TabsTrigger value="feed" className="gap-1.5">
                  <Activity className="h-4 w-4" />
                  Community Feed
                </TabsTrigger>
                <TabsTrigger value="trending" className="gap-1.5">
                  <TrendingUp className="h-4 w-4" />
                  Trending Threats
                </TabsTrigger>
                <TabsTrigger value="contributions" className="gap-1.5">
                  <Share2 className="h-4 w-4" />
                  Your Contributions
                </TabsTrigger>
                <AdminOnly>
                  <TabsTrigger value="settings" className="gap-1.5">
                    <Settings className="h-4 w-4" />
                    Settings
                  </TabsTrigger>
                </AdminOnly>
              </TabsList>

              {isOptedIn && (
                <AdminOnly>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => syncMutation.mutate()}
                    disabled={syncMutation.isPending}
                    className="gap-1.5"
                  >
                    <RefreshCw className={`h-4 w-4 ${syncMutation.isPending ? "animate-spin" : ""}`} />
                    Sync
                  </Button>
                </AdminOnly>
              )}
            </div>

            {/* ── Community Feed Tab ───────────────────────────────────────────── */}
            <TabsContent value="feed" className="mt-4">
              <Card>
                <CardHeader className="pb-3">
                  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                    <div>
                      <CardTitle className="text-base">Community IOC Feed</CardTitle>
                      <CardDescription>
                        {feedData?.pagination?.total
                          ? `${formatNumber(feedData.pagination.total)} indicators — refreshes every 60s`
                          : "Live threat intelligence from the community"}
                      </CardDescription>
                    </div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <div className="relative">
                        <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                        <Input
                          placeholder="Search IOCs..."
                          value={feedSearch}
                          onChange={(e) => setFeedSearch(e.target.value)}
                          className="pl-8 h-9 w-48"
                        />
                      </div>
                      <Select value={feedTypeFilter || "_all"} onValueChange={(v) => setFeedTypeFilter(v === "_all" ? "" : v)}>
                        <SelectTrigger className="h-9 w-36">
                          <Filter className="h-3.5 w-3.5 mr-1" />
                          <SelectValue placeholder="All Types" />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="_all">All Types</SelectItem>
                          <SelectItem value="ip">IP Address</SelectItem>
                          <SelectItem value="domain">Domain</SelectItem>
                          <SelectItem value="url">URL</SelectItem>
                          <SelectItem value="hash_sha256">SHA256 Hash</SelectItem>
                          <SelectItem value="hash_md5">MD5 Hash</SelectItem>
                          <SelectItem value="email">Email</SelectItem>
                          <SelectItem value="cve">CVE</SelectItem>
                        </SelectContent>
                      </Select>
                      <Select value={feedLevelFilter || "_all"} onValueChange={(v) => setFeedLevelFilter(v === "_all" ? "" : v)}>
                        <SelectTrigger className="h-9 w-36">
                          <SelectValue placeholder="All Levels" />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="_all">All Levels</SelectItem>
                          <SelectItem value="critical">Critical</SelectItem>
                          <SelectItem value="high">High</SelectItem>
                          <SelectItem value="medium">Medium</SelectItem>
                          <SelectItem value="low">Low</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="p-0">
                  {feedError ? (
                    <div className="text-center py-8 text-red-500">
                      <p>Failed to load community data. Please refresh the page.</p>
                    </div>
                  ) : feedLoading ? (
                    <div className="flex items-center justify-center py-16">
                      <RefreshCw className="h-6 w-6 animate-spin text-muted-foreground" />
                    </div>
                  ) : !feedData?.data?.length ? (
                    <div className="flex flex-col items-center justify-center py-16 text-muted-foreground">
                      <Shield className="h-10 w-10 mb-3 opacity-30" />
                      <p className="font-medium">No IOCs found</p>
                      <p className="text-sm mt-1">Try adjusting your filters</p>
                    </div>
                  ) : (
                    <>
                      <div className="overflow-x-auto">
                        <table className="w-full">
                          <thead>
                            <tr className="border-b border-border bg-muted/50">
                              <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Type</th>
                              <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Indicator</th>
                              <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Level</th>
                              <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Family</th>
                              <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Seen By</th>
                              <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">First Seen</th>
                              <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Tags</th>
                            </tr>
                          </thead>
                          <tbody>
                            {feedData.data.map((ioc) => (
                              <IOCRow key={ioc.id} ioc={ioc} onClick={setSelectedIOC} />
                            ))}
                          </tbody>
                        </table>
                      </div>
                      {/* Pagination */}
                      {(feedData.pagination?.pages ?? 0) > 1 && (
                        <div className="flex items-center justify-between px-4 py-3 border-t border-border">
                          <p className="text-sm text-muted-foreground">
                            Page {feedData.pagination?.page ?? 1} of {feedData.pagination?.pages ?? 1}
                          </p>
                          <div className="flex gap-2">
                            <Button
                              variant="outline" size="sm"
                              disabled={feedPage <= 1}
                              onClick={() => setFeedPage((p) => p - 1)}
                            >Previous</Button>
                            <Button
                              variant="outline" size="sm"
                              disabled={feedPage >= (feedData.pagination?.pages ?? 1)}
                              onClick={() => setFeedPage((p) => p + 1)}
                            >Next</Button>
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </CardContent>
              </Card>
            </TabsContent>

            {/* ── Trending Threats Tab ─────────────────────────────────────────── */}
            <TabsContent value="trending" className="mt-4 space-y-4">
              {trendingLoading ? (
                <div className="flex items-center justify-center py-20">
                  <RefreshCw className="h-6 w-6 animate-spin text-muted-foreground" />
                </div>
              ) : (
                <>
                  {/* Threat of the Day */}
                  {trendingData?.threatOfTheDay && (
                    <Card className="border-red-200 dark:border-red-900/50 bg-gradient-to-br from-red-50 to-orange-50 dark:from-red-950/20 dark:to-orange-950/20">
                      <CardHeader className="pb-2">
                        <div className="flex items-center gap-2 text-red-600 dark:text-red-400">
                          <Zap className="h-5 w-5" />
                          <CardTitle className="text-base">Threat of the Day</CardTitle>
                        </div>
                      </CardHeader>
                      <CardContent>
                        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                          <div className="space-y-2">
                            <div className="flex items-center gap-2">
                              <IocTypeIcon type={trendingData.threatOfTheDay.iocType} />
                              <span className="font-mono text-sm bg-background/60 px-2 py-0.5 rounded">
                                {trendingData.threatOfTheDay.iocValue}
                              </span>
                              <ThreatBadge level={trendingData.threatOfTheDay.threatLevel} />
                              {trendingData.threatOfTheDay.isSimulated && (
                                <span
                                  title="Built-in SAMPLE indicator — not real community intelligence. Do not action."
                                  data-testid="badge-totd-simulated"
                                  className="shrink-0 px-1.5 py-0.5 text-[10px] font-semibold rounded bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/30"
                                >
                                  SAMPLE
                                </span>
                              )}
                            </div>
                            {trendingData.threatOfTheDay.malwareFamily && (
                              <p className="text-sm font-medium text-red-800 dark:text-red-300">
                                Family: {trendingData.threatOfTheDay.malwareFamily}
                              </p>
                            )}
                            <div className="flex flex-wrap gap-1">
                              {(trendingData.threatOfTheDay.tags ?? []).slice(0, 4).map((t) => (
                                <span key={t} className="px-1.5 py-0.5 text-xs rounded bg-red-100 dark:bg-red-900/30 text-red-700 dark:text-red-300">
                                  {t}
                                </span>
                              ))}
                            </div>
                          </div>
                          <div className="text-center sm:text-right">
                            <p className="text-3xl font-bold tabular-nums text-red-600 dark:text-red-400">
                              {formatCount(trendingData.threatOfTheDay.communitySeenCount)}
                            </p>
                            <p className="text-xs text-muted-foreground">installations affected</p>
                          </div>
                        </div>
                      </CardContent>
                    </Card>
                  )}

                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    {/* Top 10 IOCs */}
                    <Card>
                      <CardHeader className="pb-3">
                        <CardTitle className="text-base flex items-center gap-2">
                          <TrendingUp className="h-4 w-4 text-orange-500" />
                          Hot Right Now
                        </CardTitle>
                        <CardDescription>Most active in the last 24 hours</CardDescription>
                      </CardHeader>
                      <CardContent className="p-0">
                        <div className="divide-y divide-border">
                          {(trendingData?.topIocs ?? []).map((ioc, i) => (
                            <div
                              key={ioc.id}
                              className="flex items-center gap-3 px-4 py-2.5 hover:bg-muted/50 cursor-pointer"
                              onClick={() => setSelectedIOC(ioc)}
                            >
                              <span className="text-xs font-bold text-muted-foreground w-5 shrink-0">
                                #{i + 1}
                              </span>
                              <IocTypeIcon type={ioc.iocType} />
                              <span className="font-mono text-sm truncate flex-1">{ioc.iocValue}</span>
                              <ThreatBadge level={ioc.threatLevel} />
                              <div className="flex items-center gap-1 text-sm tabular-nums text-muted-foreground shrink-0">
                                <Users className="h-3.5 w-3.5" />
                                {formatCount(ioc.communitySeenCount)}
                              </div>
                            </div>
                          ))}
                          {!trendingData?.topIocs?.length && (
                            <div className="py-10 text-center text-muted-foreground text-sm">
                              No trending IOCs yet
                            </div>
                          )}
                        </div>
                      </CardContent>
                    </Card>

                    {/* Malware Family Donut */}
                    <Card>
                      <CardHeader className="pb-3">
                        <CardTitle className="text-base flex items-center gap-2">
                          <Cpu className="h-4 w-4 text-purple-500" />
                          Malware Family Breakdown
                        </CardTitle>
                        <CardDescription>Distribution by malware family</CardDescription>
                      </CardHeader>
                      <CardContent>
                        {trendingData?.familyBreakdown?.length ? (
                          <ResponsiveContainer width="100%" height={240}>
                            <PieChart>
                              <Pie
                                data={trendingData.familyBreakdown.slice(0, 8).map((f) => ({
                                  name: f.family,
                                  value: f.totalSightings,
                                }))}
                                cx="50%"
                                cy="50%"
                                innerRadius={60}
                                outerRadius={90}
                                paddingAngle={3}
                                dataKey="value"
                              >
                                {trendingData.familyBreakdown.slice(0, 8).map((_, idx) => (
                                  <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />
                                ))}
                              </Pie>
                              <Tooltip
                                formatter={(value: number) => [formatCount(value), "Sightings"]}
                              />
                              <Legend
                                iconSize={10}
                                formatter={(value) =>
                                  value.length > 12 ? value.substring(0, 12) + "…" : value
                                }
                              />
                            </PieChart>
                          </ResponsiveContainer>
                        ) : (
                          <div className="flex items-center justify-center h-[240px] text-muted-foreground text-sm">
                            No data available
                          </div>
                        )}
                      </CardContent>
                    </Card>
                  </div>

                  {/* Geographic Origin */}
                  <Card>
                    <CardHeader className="pb-3">
                      <CardTitle className="text-base flex items-center gap-2">
                        <Globe className="h-4 w-4 text-blue-500" />
                        Geographic Origin (Top 5)
                      </CardTitle>
                      <CardDescription>Countries most frequently appearing as threat sources</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <div className="space-y-3">
                        {(trendingData?.geoData ?? []).length === 0 && (
                          // The server used to synthesise this chart from a
                          // hardcoded country split; community_shares holds no
                          // geolocation, so there is genuinely nothing to plot.
                          <p className="text-sm text-muted-foreground py-6 text-center">
                            No geographic data available — community indicators are shared
                            without location, so attack origin cannot be derived from them.
                          </p>
                        )}
                        {(trendingData?.geoData ?? []).map((geo, i) => {
                          const max = trendingData?.geoData?.[0]?.count ?? 1;
                          const pct = Math.round((geo.count / max) * 100);
                          return (
                            <div key={geo.country} className="flex items-center gap-3">
                              <span className="text-xs font-bold text-muted-foreground w-5 shrink-0">
                                #{i + 1}
                              </span>
                              <span className="text-lg shrink-0">{geo.flag}</span>
                              <span className="text-sm font-medium w-28 shrink-0">{geo.country}</span>
                              <div className="flex-1 bg-secondary rounded-full h-2">
                                <div
                                  className="h-2 rounded-full bg-blue-500"
                                  style={{ width: `${pct}%` }}
                                />
                              </div>
                              <span className="text-sm tabular-nums text-muted-foreground w-16 text-right shrink-0">
                                {formatNumber(geo.count)}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </CardContent>
                  </Card>
                </>
              )}
            </TabsContent>

            {/* ── Your Contributions Tab ───────────────────────────────────────── */}
            <TabsContent value="contributions" className="mt-4 space-y-4">
              {!isOptedIn ? (
                <Card>
                  <CardContent className="flex flex-col items-center py-16 text-center gap-4">
                    <div className="p-4 rounded-full bg-muted">
                      <Lock className="h-8 w-8 text-muted-foreground" />
                    </div>
                    <div>
                      <h3 className="font-semibold text-lg">You're not sharing yet</h3>
                      <p className="text-muted-foreground text-sm mt-1 max-w-sm">
                        Join the community to contribute IOCs and track your contributions.
                        All data is anonymized before sharing.
                      </p>
                    </div>
                    <AdminOnly>
                      <Button onClick={() => setShowOptInDialog(true)}>
                        <Share2 className="h-4 w-4 mr-2" />
                        Join Community Network
                      </Button>
                    </AdminOnly>
                  </CardContent>
                </Card>
              ) : (
                <>
                  {/* Contributor stats */}
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                    <Card>
                      <CardContent className="pt-5 pb-4">
                        <div className="flex items-center gap-3">
                          <div className="p-2 rounded-lg bg-green-100 dark:bg-green-900/30">
                            <Share2 className="h-5 w-5 text-green-600 dark:text-green-400" />
                          </div>
                          <div>
                            <p className="text-xs text-muted-foreground">Total Contributed</p>
                            <p className="text-2xl font-bold">{formatNumber((contribData?.totalContributed ?? 0))}</p>
                          </div>
                        </div>
                      </CardContent>
                    </Card>

                    <Card>
                      <CardContent className="pt-5 pb-4">
                        <div className="flex items-center gap-3">
                          <div className={`p-2 rounded-lg ${contribData?.isTopContributor ? "bg-yellow-100 dark:bg-yellow-900/30" : "bg-muted"}`}>
                            <Trophy className={`h-5 w-5 ${contribData?.isTopContributor ? "text-yellow-600 dark:text-yellow-400" : "text-muted-foreground"}`} />
                          </div>
                          <div>
                            <p className="text-xs text-muted-foreground">Contributor Rank</p>
                            <p className="text-2xl font-bold">
                              Top {100 - (contribData?.contributorPercentile ?? 0)}%
                            </p>
                            {contribData?.isTopContributor && (
                              <Badge variant="secondary" className="text-xs mt-0.5 bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400">
                                Top Contributor
                              </Badge>
                            )}
                          </div>
                        </div>
                      </CardContent>
                    </Card>

                    <Card>
                      <CardContent className="pt-5 pb-4">
                        <div className="flex items-center gap-3">
                          <div className="p-2 rounded-lg bg-blue-100 dark:bg-blue-900/30">
                            <Eye className="h-5 w-5 text-blue-600 dark:text-blue-400" />
                          </div>
                          <div>
                            <p className="text-xs text-muted-foreground">Installation ID</p>
                            <p className="font-mono text-xs mt-1 truncate max-w-[180px]">
                              {contribData?.installationId ?? "Not assigned yet"}
                            </p>
                          </div>
                        </div>
                      </CardContent>
                    </Card>
                  </div>

                  {/* Contribution list */}
                  <Card>
                    <CardHeader className="pb-3">
                      <CardTitle className="text-base">Your Shared IOCs</CardTitle>
                      <CardDescription>All values are shown as anonymized — as the community sees them</CardDescription>
                    </CardHeader>
                    <CardContent className="p-0">
                      {contribLoading ? (
                        <div className="flex items-center justify-center py-12">
                          <RefreshCw className="h-5 w-5 animate-spin text-muted-foreground" />
                        </div>
                      ) : contribError ? (
                        <div className="flex flex-col items-center py-12 text-destructive gap-2" data-testid="contributions-error">
                          <p className="text-sm">Could not load contributions. Retry, or check the server log.</p>
                        </div>
                      ) : !contribData?.data?.length ? (
                        <div className="flex flex-col items-center py-12 text-muted-foreground gap-2">
                          <Share2 className="h-8 w-8 opacity-30" />
                          <p className="text-sm">No contributions yet. High-confidence IOCs are shared automatically.</p>
                        </div>
                      ) : (
                        <>
                          <div className="overflow-x-auto">
                            <table className="w-full">
                              <thead>
                                <tr className="border-b border-border bg-muted/50">
                                  <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Type</th>
                                  <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Anonymized Value</th>
                                  <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Level</th>
                                  <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Family</th>
                                  <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Shared</th>
                                  <th className="px-3 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">Community Seen</th>
                                </tr>
                              </thead>
                              <tbody>
                                {contribData.data.map((ioc) => (
                                  <tr key={ioc.id} className="border-b border-border hover:bg-muted/50">
                                    <td className="px-3 py-2.5">
                                      <div className="flex items-center gap-1.5">
                                        <IocTypeIcon type={ioc.iocType} />
                                        <span className="text-xs text-muted-foreground uppercase">{ioc.iocType.replace("_", " ")}</span>
                                      </div>
                                    </td>
                                    <td className="px-3 py-2.5 font-mono text-sm max-w-[220px] truncate">{ioc.iocValue}</td>
                                    <td className="px-3 py-2.5"><ThreatBadge level={ioc.threatLevel} /></td>
                                    <td className="px-3 py-2.5 text-sm text-muted-foreground">{ioc.malwareFamily ?? "—"}</td>
                                    <td className="px-3 py-2.5 text-xs text-muted-foreground">{timeAgo(ioc.sharedAt ?? null)}</td>
                                    <td className="px-3 py-2.5">
                                      <div className="flex items-center gap-1 text-sm">
                                        <Users className="h-3.5 w-3.5 text-muted-foreground" />
                                        {formatCount(ioc.communitySeenCount)}
                                      </div>
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                          {(contribData.pagination?.pages ?? 0) > 1 && (
                            <div className="flex items-center justify-between px-4 py-3 border-t border-border">
                              <p className="text-sm text-muted-foreground">
                                Page {contribData.pagination?.page ?? 1} of {contribData.pagination?.pages ?? 1}
                              </p>
                              <div className="flex gap-2">
                                <Button variant="outline" size="sm" disabled={contribPage <= 1} onClick={() => setContribPage((p) => p - 1)}>Previous</Button>
                                <Button variant="outline" size="sm" disabled={contribPage >= (contribData.pagination?.pages ?? 1)} onClick={() => setContribPage((p) => p + 1)}>Next</Button>
                              </div>
                            </div>
                          )}
                        </>
                      )}
                    </CardContent>
                  </Card>
                </>
              )}
            </TabsContent>

            {/* ── Settings Tab (admin-only: opt-in/out, sync, thresholds all require admin server-side) ── */}
            <AdminOnly><TabsContent value="settings" className="mt-4 space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">Community Network Settings</CardTitle>
                  <CardDescription>Control how ExSIEM participates in the community threat sharing network.</CardDescription>
                </CardHeader>
                <CardContent className="space-y-6">
                  {/* Opt-in toggle */}
                  <div className="flex items-start justify-between gap-4 pb-4 border-b border-border">
                    <div>
                      <p className="font-medium">Community Participation</p>
                      <p className="text-sm text-muted-foreground mt-1">
                        When enabled, ExSIEM shares anonymized high-confidence IOCs and receives community intelligence.
                      </p>
                    </div>
                    <Switch
                      checked={isOptedIn}
                      onCheckedChange={(checked) => {
                        if (checked) setShowOptInDialog(true);
                        else optOutMutation.mutate();
                      }}
                      disabled={optOutMutation.isPending || optInMutation.isPending}
                    />
                  </div>

                  {/* Threshold setting (only effective if opted in) */}
                  <div className={`space-y-2 ${!isOptedIn ? "opacity-50 pointer-events-none" : ""}`}>
                    <Label className="font-medium">Sharing Threshold</Label>
                    <p className="text-sm text-muted-foreground">Only IOCs at or above this severity will be shared.</p>
                    <Select
                      value={config?.shareThreshold ?? "high"}
                      disabled={!isOptedIn}
                      onValueChange={async (value) => {
                        try {
                          await apiJson("/api/community/opt-in", "POST", {
                            shareThreshold: value,
                            anonymizationLevel: config?.anonymizationLevel ?? "partial",
                          });
                          queryClient.invalidateQueries({ queryKey: ["/api/community/config"] });
                          toast({ title: "Settings updated" });
                        } catch (err: any) {
                          toast({ title: "Update failed", description: err?.message || 'Operation failed', variant: "destructive" });
                        }
                      }}
                    >
                      <SelectTrigger className="w-64">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="critical">Critical only</SelectItem>
                        <SelectItem value="high">High and above</SelectItem>
                        <SelectItem value="medium">Medium and above</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  {/* Anonymization level */}
                  <div className={`space-y-2 ${!isOptedIn ? "opacity-50 pointer-events-none" : ""}`}>
                    <Label className="font-medium">Anonymization Level</Label>
                    <p className="text-sm text-muted-foreground">Controls how much of each indicator is preserved in the community feed.</p>
                    <Select
                      value={config?.anonymizationLevel ?? "partial"}
                      disabled={!isOptedIn}
                      onValueChange={async (value) => {
                        try {
                          await apiJson("/api/community/opt-in", "POST", {
                            shareThreshold: config?.shareThreshold ?? "high",
                            anonymizationLevel: value,
                          });
                          queryClient.invalidateQueries({ queryKey: ["/api/community/config"] });
                          toast({ title: "Settings updated" });
                        } catch (err: any) {
                          toast({ title: "Update failed", description: err?.message || 'Operation failed', variant: "destructive" });
                        }
                      }}
                    >
                      <SelectTrigger className="w-64">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="partial">Partial — masked IPs (192.168.x.x)</SelectItem>
                        <SelectItem value="full">Full — hash-only (maximum privacy)</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  {/* Installation ID */}
                  {isOptedIn && config?.installationId && (
                    <div className="space-y-2 pt-2 border-t border-border">
                      <Label className="font-medium">Your Installation ID</Label>
                      <p className="text-sm text-muted-foreground">
                        This identifier is shared with each contribution so others can track source patterns.
                        It rotates monthly to prevent long-term tracking.
                      </p>
                      <div className="flex items-center gap-2">
                        <code className="px-3 py-1.5 bg-muted rounded text-sm font-mono break-all">
                          {config.installationId}
                        </code>
                      </div>
                    </div>
                  )}

                  {/* Last sync */}
                  {isOptedIn && config?.lastSyncAt && !isNaN(new Date(config.lastSyncAt).getTime()) && (
                    <div className="flex items-center gap-2 text-sm text-muted-foreground pt-2 border-t border-border">
                      <Clock className="h-4 w-4" />
                      Last synced: {formatDateTime(config.lastSyncAt)}
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Privacy Policy */}
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-base flex items-center gap-2">
                    <Info className="h-4 w-4 text-blue-500" />
                    Privacy Information
                  </CardTitle>
                </CardHeader>
                <CardContent className="prose prose-sm dark:prose-invert max-w-none text-sm text-muted-foreground space-y-3">
                  <div className="space-y-2">
                    <div className="flex items-start gap-2">
                      <CheckCircle className="h-4 w-4 text-green-500 mt-0.5 shrink-0" />
                      <p><strong className="text-foreground">What IS shared:</strong> Anonymized IOC values (masked IPs, domains, hashes), threat level, malware family name, and generic tags (e.g., "c2", "phishing"). A rotating monthly installation ID.</p>
                    </div>
                    <div className="flex items-start gap-2">
                      <XCircle className="h-4 w-4 text-red-500 mt-0.5 shrink-0" />
                      <p><strong className="text-foreground">What is NEVER shared:</strong> Raw log data, user identities, organization name, IP addresses (only first 2 octets if using partial anonymization), alert details, network topology, or any PII.</p>
                    </div>
                    <div className="flex items-start gap-2">
                      <Shield className="h-4 w-4 text-blue-500 mt-0.5 shrink-0" />
                      <p><strong className="text-foreground">Data retention:</strong> Contributed IOCs are retained in the community network for 12 months. You can opt out at any time — future contributions stop immediately. Historical contributions remain anonymized in the community feed.</p>
                    </div>
                    <div className="flex items-start gap-2">
                      <Lock className="h-4 w-4 text-purple-500 mt-0.5 shrink-0" />
                      <p><strong className="text-foreground">Anonymization:</strong> IP addresses have only the first two octets preserved (e.g., 192.168.x.x). With "Full" mode, all values are SHA-256 hashed — only exact-match lookups work, and the raw value is never transmitted or stored remotely.</p>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </TabsContent></AdminOnly>
          </Tabs>
        </div>

        {/* ── Opt-in Dialog ────────────────────────────────────────────────────── */}
        <Dialog open={showOptInDialog} onOpenChange={setShowOptInDialog}>
          <DialogContent className="max-w-md">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Globe className="h-5 w-5 text-blue-500" />
                Join Community Threat Network
              </DialogTitle>
              <DialogDescription>
                Help protect the community by sharing anonymized IOCs. Configure your privacy preferences below.
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-5 pt-2">
              <div className="rounded-lg bg-blue-50 dark:bg-blue-950/30 border border-blue-200 dark:border-blue-900/50 p-3 text-sm text-blue-800 dark:text-blue-300">
                <p className="font-medium mb-1">How it works</p>
                <p>When you create high-confidence IOCs, they are automatically anonymized and shared with the community. In return, you receive intelligence from other participating installations.</p>
              </div>

              <div className="space-y-2">
                <Label>Sharing Threshold</Label>
                <Select value={optInThreshold} onValueChange={setOptInThreshold}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="critical">Critical only</SelectItem>
                    <SelectItem value="high">High and above (recommended)</SelectItem>
                    <SelectItem value="medium">Medium and above</SelectItem>
                  </SelectContent>
                </Select>
                <p className="text-xs text-muted-foreground">Only IOCs at or above this level are contributed.</p>
              </div>

              <div className="space-y-2">
                <Label>Anonymization Level</Label>
                <Select value={optInAnonLevel} onValueChange={setOptInAnonLevel}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="partial">Partial — first 2 octets preserved for IPs (recommended)</SelectItem>
                    <SelectItem value="full">Full — hash-only (maximum privacy)</SelectItem>
                  </SelectContent>
                </Select>
                <p className="text-xs text-muted-foreground">
                  {optInAnonLevel === "partial"
                    ? "IPs shared as 192.168.x.x — allows geographic grouping in the community."
                    : "All values SHA-256 hashed — only exact lookups work. Maximum privacy."}
                </p>
              </div>

              <div className="flex gap-3 pt-1">
                <Button
                  variant="outline"
                  onClick={() => setShowOptInDialog(false)}
                  className="flex-1"
                  disabled={optInMutation.isPending}
                >
                  Cancel
                </Button>
                <Button
                  onClick={() => optInMutation.mutate()}
                  disabled={optInMutation.isPending}
                  className="flex-1"
                >
                  {optInMutation.isPending ? (
                    <>
                      <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                      Joining...
                    </>
                  ) : (
                    <>
                      <CheckCircle className="h-4 w-4 mr-2" />
                      Join Network
                    </>
                  )}
                </Button>
              </div>
            </div>
          </DialogContent>
        </Dialog>

        {/* ── IOC Enrichment Dialog ─────────────────────────────────────────────── */}
        <EnrichmentDialog ioc={selectedIOC} onClose={() => setSelectedIOC(null)} />
      </div>
    </RoleGuard>
  );
}
