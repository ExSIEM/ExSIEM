import { useState, useMemo, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Slider } from "@/components/ui/slider";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { 
  Target, 
  Search, 
  Filter, 
  Network, 
  ExternalLink, 
  FileText, 
  Database, 
  Users, 
  Edit, 
  Trash2, 
  Clock, 
  Calendar,
  Shield,
  AlertTriangle,
  ArrowLeft,
  RefreshCw,
  Settings,
  Archive,
  CheckCircle,
  XCircle
} from "lucide-react";
import { Link } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";

interface OffenseArtifact {
  id: string;
  offenseId: string;
  artifactType: string;
  value: string;
  description?: string;
  source: string;
  confidence: number;
  isMalicious: boolean;
  threatIntelMatch: boolean;
  metadata?: any;
  retentionDays: number;
  expiresAt?: string;
  tenantId?: string;
  firstSeen: string;
  lastSeen: string;
  createdAt: string;
}

interface Offense {
  id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  category: string;
  source: string;
  riskScore: number;
  iocCount: number;
  logCount: number;
  artifactCount: number;
  mispTags?: string[];
  createdAt: string;
  resolvedAt?: string;
  lastUpdated: string;
}

interface ArtifactStats {
  total: number;
  malicious: number;
  threatIntelMatches: number;
  expiringSoon: number;
}

interface ArtifactPage {
  artifacts: OffenseArtifact[];
  total: number;
  limit: number;
  offset: number;
  stats: ArtifactStats;
}

// Server page size. The list used to be a single un-paged fetch that the
// server hard-capped at 2,000 rows — everything past that was simply
// invisible. Paging by offset removes the ceiling.
const ARTIFACT_PAGE_SIZE = 500;

const ARTIFACT_TYPES = [
  { value: "ip_address", label: "IP Address", icon: Network },
  { value: "domain", label: "Domain", icon: ExternalLink },
  { value: "url", label: "URL", icon: ExternalLink },
  { value: "file_hash", label: "File Hash", icon: FileText },
  { value: "email", label: "Email", icon: Database },
  { value: "user_account", label: "User Account", icon: Users },
  { value: "process", label: "Process", icon: Target },
  { value: "registry_key", label: "Registry Key", icon: Settings },
  { value: "certificate", label: "Certificate", icon: Shield },
  { value: "malware_sample", label: "Malware Sample", icon: AlertTriangle },
];

export default function ArtifactsPage() {
  const [searchQuery, setSearchQuery] = useState("");
  const [filterType, setFilterType] = useState<string>("all");
  const [filterMalicious, setFilterMalicious] = useState<string>("all");
  const [editingArtifact, setEditingArtifact] = useState<OffenseArtifact | null>(null);
  const [editingOffense, setEditingOffense] = useState<Offense | null>(null);
  const [retentionDays, setRetentionDays] = useState(90);
  const [offenseRetentionDays, setOffenseRetentionDays] = useState(365);
  const [activeTab, setActiveTab] = useState("iocs");
  const [offenseStatusFilter, setOffenseStatusFilter] = useState<string>("all");
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const {
    data: artifactPages,
    isLoading,
    isError: artifactsError,
    fetchNextPage,
    hasNextPage,
    isFetchingNextPage,
  } = useInfiniteQuery<ArtifactPage>({
    // Prefix-matches the ["/api/offense-artifacts"] invalidations fired by the
    // edit/delete mutations below, so those keep working unchanged.
    queryKey: ["/api/offense-artifacts", "tenant-paged"],
    queryFn: ({ pageParam }) =>
      apiJson<ArtifactPage>(`/api/offense-artifacts?limit=${ARTIFACT_PAGE_SIZE}&offset=${pageParam}`),
    initialPageParam: 0,
    getNextPageParam: (lastPage, pages) => {
      const loaded = pages.reduce((n, p) => n + p.artifacts.length, 0);
      // A short page means the table is exhausted even if `total` grew since.
      return lastPage.artifacts.length === lastPage.limit && loaded < lastPage.total ? loaded : undefined;
    },
  });

  const artifacts = useMemo(
    () => artifactPages?.pages.flatMap((p) => p.artifacts) ?? [],
    [artifactPages]
  );
  // Aggregates computed server-side over the whole tenant, not just loaded pages.
  const artifactStats: ArtifactStats | undefined = artifactPages?.pages[0]?.stats;
  const totalArtifactsOnServer = artifactStats?.total ?? artifacts.length;

  const { data: offenses = [] } = useQuery<Offense[]>({
    queryKey: ["/api/offenses"],
  });

  // The Closed Offenses tab needs closed rows specifically. /api/offenses with no
  // filter returns the newest 500 of ANY status, so on a tenant with hundreds of
  // open offenses, filtering that page client-side made closed ones vanish from
  // this tab entirely. Ask the server for the closed statuses directly — and
  // for the SEARCH and the status filter too: the tab used to fetch the newest
  // 200 closed offenses and search them in the browser, so "Closed Offenses
  // (200)" was the cap, not the count, and an older closed offense could not
  // be found. The term is debounced; the list pages by offset and reads
  // X-Total-Count.
  const [closedSearch, setClosedSearch] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setClosedSearch(searchQuery.trim()), 300);
    return () => clearTimeout(t);
  }, [searchQuery]);
  const CLOSED_FETCH = 200;
  const closedStatusParam = offenseStatusFilter === "all" ? "resolved,closed,false_positive" : offenseStatusFilter;
  const {
    data: closedPages, isError: closedError, fetchNextPage: fetchMoreClosed, hasNextPage: hasMoreClosed, isFetchingNextPage: isFetchingMoreClosed,
  } = useInfiniteQuery<{ items: Offense[]; total: number }>({
    queryKey: ["/api/offenses", "closed-for-artifacts", closedStatusParam, closedSearch],
    queryFn: async ({ pageParam }) => {
      const params = new URLSearchParams({ status: closedStatusParam, limit: String(CLOSED_FETCH), offset: String(pageParam) });
      if (closedSearch) params.set("search", closedSearch);
      const r = await apiRequest(`/api/offenses?${params}`, "GET");
      if (!r.ok) throw new Error(`Failed to fetch closed offenses: ${r.status}`);
      const items = await r.json();
      const total = parseInt(r.headers.get("X-Total-Count") || "0", 10);
      return { items: Array.isArray(items) ? items : [], total: Number.isFinite(total) ? total : 0 };
    },
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((n, p) => n + p.items.length, 0);
      return last.items.length === CLOSED_FETCH && loaded < last.total ? loaded : undefined;
    },
  });
  const closedOffensesData = useMemo(() => closedPages?.pages.flatMap((p) => p.items) ?? [], [closedPages]);
  const closedTotal = closedPages?.pages[0]?.total ?? closedOffensesData.length;

  const updateArtifactMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: Partial<OffenseArtifact> }) => {
      return apiJson(`/api/offense-artifacts/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/offense-artifacts"] });
      setEditingArtifact(null);
      toast({
        title: "Artifact Updated",
        description: "The artifact has been updated successfully.",
      });
    },
    onError: (err: any) => {
      toast({
        title: "Error",
        description: err?.message || "Failed to update artifact.",
        variant: "destructive",
      });
    },
  });

  const deleteArtifactMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/offense-artifacts/${id}`, "DELETE", {});
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/offense-artifacts"] });
      toast({
        title: "Artifact Deleted",
        description: "The artifact has been deleted successfully.",
      });
    },
    onError: (err: any) => {
      toast({
        title: "Error",
        description: err?.message || "Failed to delete artifact.",
        variant: "destructive",
      });
    },
  });

  const getArtifactTypeInfo = (type: string) => {
    return ARTIFACT_TYPES.find(t => t.value === type) || { value: type, label: type, icon: Target };
  };

  // Closed/resolved offenses that have moved from active to artifacts for AI learning
  const closedOffenses = useMemo(
    () => (Array.isArray(closedOffensesData) ? closedOffensesData : []),
    [closedOffensesData]
  );

  // Every rendered card used to do offenses.find() (100 cards × up to 500
  // offenses per render). Index titles once instead; active offenses are
  // inserted last so they win on id collision, matching the old find order.
  const offenseTitleById = useMemo(() => {
    const titles = new Map<string, string>();
    for (const o of closedOffenses) titles.set(o.id, o.title);
    for (const o of offenses) titles.set(o.id, o.title);
    return titles;
  }, [offenses, closedOffenses]);

  const getOffenseTitle = (offenseId: string) =>
    offenseTitleById.get(offenseId) || "Unknown Offense";

  // Every loaded artifact is re-filtered here — memoize on the actual inputs
  // instead of re-scanning on every unrelated re-render/keystroke.
  const filteredArtifacts = useMemo(
    () =>
      artifacts.filter((artifact: OffenseArtifact) => {
        const matchesSearch =
          (artifact.value || '').toLowerCase().includes(searchQuery.toLowerCase()) ||
          artifact.description?.toLowerCase().includes(searchQuery.toLowerCase()) ||
          (artifact.source || '').toLowerCase().includes(searchQuery.toLowerCase());

        const matchesType = filterType === "all" || artifact.artifactType === filterType;
        const matchesMalicious = filterMalicious === "all" ||
          (filterMalicious === "malicious" && artifact.isMalicious) ||
          (filterMalicious === "safe" && !artifact.isMalicious);

        return matchesSearch && matchesType && matchesMalicious;
      }),
    [artifacts, searchQuery, filterType, filterMalicious]
  );

  // Cap what reaches the DOM. Each row renders as a card with badges and action
  // buttons — mapping thousands at once froze the tab on artifact-heavy tenants.
  // Filters still search every loaded page.
  const MAX_RENDERED_ARTIFACTS = 100;
  const visibleArtifacts = filteredArtifacts.slice(0, MAX_RENDERED_ARTIFACTS);

  // The server did the searching and the status filtering; these are its rows.
  const filteredClosedOffenses = closedOffenses;

  const getSeverityColor = (severity: string) => {
    switch (severity?.toLowerCase()) {
      case "critical": return "text-red-600 dark:text-red-400 bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900";
      case "high": return "text-orange-600 dark:text-orange-400 bg-orange-50 dark:bg-orange-950/40 border-orange-200 dark:border-orange-900";
      case "medium": return "text-yellow-600 dark:text-yellow-400 bg-yellow-50 dark:bg-yellow-950/40 border-yellow-200 dark:border-yellow-900";
      case "low": return "text-green-600 dark:text-green-400 bg-green-50 dark:bg-green-950/40 border-green-200 dark:border-green-900";
      default: return "text-muted-foreground bg-muted/50 border-border";
    }
  };

  const getStatusBadge = (status: string) => {
    switch (status) {
      case "resolved": return <Badge className="bg-green-100 text-green-800"><CheckCircle className="h-3 w-3 mr-1" />Resolved</Badge>;
      case "closed": return <Badge className="bg-blue-100 text-blue-800"><Archive className="h-3 w-3 mr-1" />Closed</Badge>;
      case "false_positive": return <Badge className="bg-muted text-muted-foreground"><XCircle className="h-3 w-3 mr-1" />False Positive</Badge>;
      default: return <Badge>{status}</Badge>;
    }
  };

  const handleEditArtifact = (artifact: OffenseArtifact) => {
    setEditingArtifact(artifact);
    setRetentionDays(artifact.retentionDays || 90);
  };

  const handleSaveArtifact = () => {
    if (!editingArtifact) return;

    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + retentionDays);

    updateArtifactMutation.mutate({
      id: editingArtifact.id,
      data: {
        retentionDays,
        expiresAt: expiresAt.toISOString(),
        isMalicious: editingArtifact.isMalicious,
        confidence: editingArtifact.confidence,
        description: editingArtifact.description,
      }
    });
  };

  const formatDate = (dateStr: string) => {
    if (!dateStr) return '—';
    const d = new Date(dateStr);
    if (isNaN(d.getTime())) return '—';
    return d.toLocaleDateString('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    });
  };

  const getDaysUntilExpiry = (expiresAt?: string) => {
    if (!expiresAt) return null;
    const now = new Date();
    const expires = new Date(expiresAt);
    const days = Math.ceil((expires.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));
    return days;
  };

  if (artifactsError) {
    return (
      <div className="text-center py-8 text-red-500">
        <p>Failed to load artifacts. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary"></div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        <SIEMNavigation title="Artifact Management" />
      
        <div className="container mx-auto p-6">
          <div className="flex items-center justify-between mb-6">
            <div className="flex items-center gap-4">
              <Button variant="outline" size="sm" data-testid="button-back-home" onClick={() => window.history.back()}>
                <ArrowLeft className="h-4 w-4 mr-2" />
                Back
              </Button>
              <div>
                <h1 className="text-3xl font-bold">Artifact Management</h1>
                <p className="text-muted-foreground">View, edit, and manage digital artifacts across all offenses</p>
              </div>
            </div>
            <Button 
              variant="outline" 
              onClick={() => queryClient.invalidateQueries({ queryKey: ["/api/offense-artifacts"] })}
              data-testid="button-refresh-artifacts"
            >
              <RefreshCw className="h-4 w-4 mr-2" />
              Refresh
            </Button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-blue-100 rounded-lg dark:bg-blue-900/30">
                    <Target className="h-6 w-6 text-blue-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold" data-testid="text-total-artifacts">{totalArtifactsOnServer}</p>
                    <p className="text-sm text-muted-foreground">Total Artifacts</p>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-red-100 rounded-lg dark:bg-red-900/30">
                    <AlertTriangle className="h-6 w-6 text-red-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold" data-testid="text-malicious-artifacts">
                      {artifactStats?.malicious ?? artifacts.filter((a: OffenseArtifact) => a.isMalicious).length}
                    </p>
                    <p className="text-sm text-muted-foreground">Malicious</p>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-green-100 rounded-lg dark:bg-green-900/30">
                    <Shield className="h-6 w-6 text-green-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold" data-testid="text-threat-intel-matches">
                      {artifactStats?.threatIntelMatches ?? artifacts.filter((a: OffenseArtifact) => a.threatIntelMatch).length}
                    </p>
                    <p className="text-sm text-muted-foreground">Threat Intel Matches</p>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-orange-100 rounded-lg dark:bg-orange-900/30">
                    <Clock className="h-6 w-6 text-orange-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold" data-testid="text-expiring-soon">
                      {artifactStats?.expiringSoon ?? artifacts.filter((a: OffenseArtifact) => {
                        const days = getDaysUntilExpiry(a.expiresAt);
                        return days !== null && days <= 7;
                      }).length}
                    </p>
                    <p className="text-sm text-muted-foreground">Expiring Soon</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
            <TabsList className="grid w-full grid-cols-2">
              <TabsTrigger value="iocs" className="flex items-center gap-2" data-testid="tab-iocs">
                <Target className="h-4 w-4" />
                IOC Artifacts ({filteredArtifacts.length})
              </TabsTrigger>
              <TabsTrigger value="offenses" className="flex items-center gap-2" data-testid="tab-closed-offenses">
                <Archive className="h-4 w-4" />
                Closed Offenses ({closedTotal > closedOffenses.length ? `${closedOffenses.length} of ${closedTotal}` : closedOffenses.length})
              </TabsTrigger>
            </TabsList>

            <TabsContent value="iocs" className="space-y-4">
              <Card>
                <CardContent className="p-4">
                  <div className="flex flex-col md:flex-row gap-4">
                    <div className="flex-1 relative">
                      <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                      <Input
                        placeholder="Search artifacts by value, description, or source..."
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        className="pl-10"
                        data-testid="input-search-artifacts"
                      />
                    </div>
                  
                    <Select value={filterType} onValueChange={setFilterType}>
                      <SelectTrigger className="w-[180px]" data-testid="select-filter-type">
                        <Filter className="h-4 w-4 mr-2" />
                        <SelectValue placeholder="Filter by type" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Types</SelectItem>
                        {ARTIFACT_TYPES.map(type => (
                          <SelectItem key={type.value} value={type.value}>{type.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>

                    <Select value={filterMalicious} onValueChange={setFilterMalicious}>
                      <SelectTrigger className="w-[180px]" data-testid="select-filter-malicious">
                        <Shield className="h-4 w-4 mr-2" />
                        <SelectValue placeholder="Filter by status" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Status</SelectItem>
                        <SelectItem value="malicious">Malicious Only</SelectItem>
                        <SelectItem value="safe">Safe Only</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </CardContent>
              </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Target className="h-5 w-5" />
                Digital Artifacts ({filteredArtifacts.length})
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {filteredArtifacts.length === 0 ? (
                  <div className="text-center py-12">
                    <Target className="mx-auto h-12 w-12 text-gray-500 dark:text-gray-400 mb-4" />
                    <p className="text-lg font-medium text-muted-foreground">No artifacts found</p>
                    <p className="text-sm text-muted-foreground">
                      {searchQuery || filterType !== "all" || filterMalicious !== "all" 
                        ? "Try adjusting your search or filters" 
                        : "Artifacts will appear here when linked to offenses"}
                    </p>
                  </div>
                ) : (
                  visibleArtifacts.map((artifact: OffenseArtifact) => {
                    const typeInfo = getArtifactTypeInfo(artifact.artifactType);
                    const IconComponent = typeInfo.icon;
                    const daysUntilExpiry = getDaysUntilExpiry(artifact.expiresAt);
                  
                    return (
                      <div 
                        key={artifact.id} 
                        className="border rounded-lg p-4 hover:bg-muted/50 transition-colors"
                        data-testid={`artifact-item-${artifact.id}`}
                      >
                        <div className="flex items-start justify-between">
                          <div className="flex items-start gap-4">
                            <div className={`p-2 rounded-lg ${artifact.isMalicious ? 'bg-red-100 dark:bg-red-900/30' : 'bg-blue-100 dark:bg-blue-900/30'}`}>
                              <IconComponent className={`h-5 w-5 ${artifact.isMalicious ? 'text-red-600' : 'text-blue-600'}`} />
                            </div>
                            <div className="flex-1">
                              <div className="flex items-center gap-2 mb-1">
                                <code className="font-mono text-sm bg-muted px-2 py-1 rounded">
                                  {artifact.value}
                                </code>
                                <Badge variant="outline">{typeInfo.label}</Badge>
                                {artifact.isMalicious && (
                                  <Badge variant="destructive">Malicious</Badge>
                                )}
                                {artifact.threatIntelMatch && (
                                  <Badge className="bg-purple-100 text-purple-700 dark:bg-purple-900/30 dark:text-purple-300">
                                    Threat Intel Match
                                  </Badge>
                                )}
                              </div>
                              {artifact.description && (
                                <p className="text-sm text-muted-foreground mb-2">{artifact.description}</p>
                              )}
                              <div className="flex flex-wrap gap-4 text-xs text-muted-foreground">
                                <span className="flex items-center gap-1">
                                  <Database className="h-3 w-3" />
                                  Source: {artifact.source}
                                </span>
                                <span className="flex items-center gap-1">
                                  <Target className="h-3 w-3" />
                                  Confidence: {artifact.confidence}%
                                </span>
                                <span className="flex items-center gap-1">
                                  <Clock className="h-3 w-3" />
                                  First seen: {formatDate(artifact.firstSeen)}
                                </span>
                                <span className="flex items-center gap-1">
                                  <Calendar className="h-3 w-3" />
                                  Retention: {artifact.retentionDays || 90} days
                                </span>
                                {daysUntilExpiry !== null && (
                                  <span className={`flex items-center gap-1 ${daysUntilExpiry <= 7 ? 'text-orange-600 font-medium' : ''}`}>
                                    <AlertTriangle className="h-3 w-3" />
                                    {daysUntilExpiry > 0 ? `Expires in ${daysUntilExpiry} days` : 'Expired'}
                                  </span>
                                )}
                              </div>
                              <div className="mt-2">
                                <Link href={`/offenses/${artifact.offenseId}`}>
                                  <Badge variant="secondary" className="cursor-pointer hover:bg-secondary/80">
                                    Offense: {getOffenseTitle(artifact.offenseId)}
                                  </Badge>
                                </Link>
                              </div>
                            </div>
                          </div>
                          <div className="flex items-center gap-2">
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => handleEditArtifact(artifact)}
                              data-testid={`button-edit-artifact-${artifact.id}`}
                              aria-label="Edit artifact"
                              title="Edit artifact"
                            >
                              <Edit className="h-4 w-4" />
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="text-red-600 hover:text-red-700 hover:bg-red-100"
                              onClick={() => {
                                if (confirm("Are you sure you want to delete this artifact?")) {
                                  deleteArtifactMutation.mutate(artifact.id);
                                }
                              }}
                              data-testid={`button-delete-artifact-${artifact.id}`}
                              aria-label="Delete artifact"
                              title="Delete artifact"
                             disabled={deleteArtifactMutation.isPending && deleteArtifactMutation.variables === artifact.id}>
                              <Trash2 className="h-4 w-4" />
                            </Button>
                          </div>
                        </div>
                      </div>
                    );
                  })
                )}
                {filteredArtifacts.length > visibleArtifacts.length && (
                  <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-700 dark:text-amber-400">
                    Showing the first {visibleArtifacts.length} of {filteredArtifacts.length} artifacts. Use search or the type / status filters to narrow the list.
                  </div>
                )}
                {hasNextPage && (
                  <div className="flex flex-col sm:flex-row sm:items-center gap-2 sm:justify-between rounded-md border px-3 py-2 text-sm text-muted-foreground">
                    <span data-testid="text-artifacts-loaded">
                      Loaded {artifacts.length.toLocaleString()} of {totalArtifactsOnServer.toLocaleString()} artifacts — search and filters cover only what&apos;s loaded.
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => fetchNextPage()}
                      disabled={isFetchingNextPage}
                      data-testid="button-load-more-artifacts"
                    >
                      {isFetchingNextPage ? "Loading…" : "Load more"}
                    </Button>
                  </div>
                )}
              </div>
            </CardContent>
          </Card>
            </TabsContent>

            <TabsContent value="offenses" className="space-y-4">
              <Card>
                <CardContent className="p-4">
                  <div className="flex flex-col md:flex-row gap-4">
                    <div className="flex-1 relative">
                      <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                      <Input
                        placeholder="Search closed offenses..."
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        className="pl-10"
                        data-testid="input-search-closed-offenses"
                      />
                    </div>
                  
                    <Select value={offenseStatusFilter} onValueChange={setOffenseStatusFilter}>
                      <SelectTrigger className="w-[180px]" data-testid="select-offense-status">
                        <Filter className="h-4 w-4 mr-2" />
                        <SelectValue placeholder="Filter by status" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Closed</SelectItem>
                        <SelectItem value="resolved">Resolved</SelectItem>
                        <SelectItem value="closed">Closed</SelectItem>
                        <SelectItem value="false_positive">False Positive</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Archive className="h-5 w-5" />
                    Closed Offenses ({closedTotal > filteredClosedOffenses.length ? `${filteredClosedOffenses.length} of ${closedTotal}` : filteredClosedOffenses.length})
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    {closedError ? (
                      <div className="text-center py-12 text-destructive" data-testid="closed-offenses-error">
                        <p className="text-sm">Could not load closed offenses. Retry, or check the server log.</p>
                      </div>
                    ) : filteredClosedOffenses.length === 0 ? (
                      <div className="text-center py-12">
                        <Archive className="mx-auto h-12 w-12 text-gray-500 dark:text-gray-400 mb-4" />
                        <p className="text-lg font-medium text-muted-foreground">No closed offenses found</p>
                        <p className="text-sm text-muted-foreground">
                          Resolved, closed, and false positive offenses will appear here for AI learning
                        </p>
                      </div>
                    ) : (
                      filteredClosedOffenses.map((offense: Offense) => (
                        <div 
                          key={offense.id} 
                          className="border rounded-lg p-4 hover:bg-muted/50 transition-colors"
                          data-testid={`closed-offense-${offense.id}`}
                        >
                          <div className="flex items-start justify-between">
                            <div className="flex-1">
                              <div className="flex items-center gap-2 mb-2">
                                <h3 className="font-semibold text-lg">{offense.title}</h3>
                                {getStatusBadge(offense.status)}
                                <Badge className={getSeverityColor(offense.severity)}>
                                  {offense.severity}
                                </Badge>
                              </div>
                              <p className="text-sm text-muted-foreground mb-3 line-clamp-2">
                                {offense.description}
                              </p>
                              <div className="flex flex-wrap gap-4 text-xs text-muted-foreground">
                                <span className="flex items-center gap-1">
                                  <Target className="h-3 w-3" />
                                  Category: {offense.category}
                                </span>
                                <span className="flex items-center gap-1">
                                  <Shield className="h-3 w-3" />
                                  Risk Score: {offense.riskScore}
                                </span>
                                <span className="flex items-center gap-1">
                                  <Database className="h-3 w-3" />
                                  {offense.artifactCount} Artifacts
                                </span>
                                <span className="flex items-center gap-1">
                                  <FileText className="h-3 w-3" />
                                  {offense.logCount} Logs
                                </span>
                                <span className="flex items-center gap-1">
                                  <Clock className="h-3 w-3" />
                                  Closed: {formatDate(offense.resolvedAt || offense.lastUpdated)}
                                </span>
                              </div>
                              {offense.mispTags && offense.mispTags.length > 0 && (
                                <div className="flex flex-wrap gap-1 mt-2">
                                  {offense.mispTags.slice(0, 5).map((tag, idx) => (
                                    <Badge key={idx} variant="outline" className="text-xs">
                                      {tag}
                                    </Badge>
                                  ))}
                                  {offense.mispTags.length > 5 && (
                                    <Badge variant="outline" className="text-xs">
                                      +{offense.mispTags.length - 5} more
                                    </Badge>
                                  )}
                                </div>
                              )}
                            </div>
                            <Button variant="outline" size="sm" data-testid={`button-view-offense-${offense.id}`} onClick={() => window.location.href = `/offenses/${offense.id}`}>
                              <ExternalLink className="h-4 w-4 mr-1" />
                              View
                            </Button>
                          </div>
                        </div>
                      ))
                    )}
                    {hasMoreClosed && (
                      <div className="flex justify-center pt-2">
                        <Button variant="outline" size="sm" onClick={() => void fetchMoreClosed()} disabled={isFetchingMoreClosed} data-testid="button-load-more-closed-offenses">
                          {isFetchingMoreClosed ? "Loading…" : `Load ${Math.min(CLOSED_FETCH, closedTotal - closedOffenses.length)} more (${closedTotal - closedOffenses.length} on the server)`}
                        </Button>
                      </div>
                    )}
                  </div>
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </div>

        <Dialog open={!!editingArtifact} onOpenChange={(open) => !open && setEditingArtifact(null)}>
          <DialogContent className="max-w-md">
            <DialogHeader>
              <DialogTitle>Edit Artifact</DialogTitle>
              <DialogDescription>
                Modify artifact properties and retention settings
              </DialogDescription>
            </DialogHeader>
          
            {editingArtifact && (
              <div className="space-y-4">
                <div>
                  <label className="text-sm font-medium">Value</label>
                  <code className="block mt-1 text-sm bg-muted p-2 rounded font-mono">
                    {editingArtifact.value}
                  </code>
                </div>

                <div>
                  <label className="text-sm font-medium">Description</label>
                  <Input
                    value={editingArtifact.description || ""}
                    onChange={(e) => setEditingArtifact({...editingArtifact, description: e.target.value})}
                    placeholder="Add a description..."
                    data-testid="input-artifact-description"
                  />
                </div>

                <div>
                  <label className="text-sm font-medium">Confidence Level: {editingArtifact.confidence}%</label>
                  <Slider
                    value={[editingArtifact.confidence]}
                    onValueChange={(value) => setEditingArtifact({...editingArtifact, confidence: value[0]})}
                    max={100}
                    step={5}
                    className="mt-2"
                    data-testid="slider-confidence"
                  />
                </div>

                <div>
                  <label className="text-sm font-medium">Retention Period: {retentionDays} days</label>
                  <Slider
                    value={[retentionDays]}
                    onValueChange={(value) => setRetentionDays(value[0])}
                    min={7}
                    max={365}
                    step={7}
                    className="mt-2"
                    data-testid="slider-retention"
                  />
                  <p className="text-xs text-muted-foreground mt-1">
                    Artifact will expire on {new Date(Date.now() + retentionDays * 24 * 60 * 60 * 1000).toLocaleDateString()}
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    id="isMalicious"
                    checked={editingArtifact.isMalicious}
                    onChange={(e) => setEditingArtifact({...editingArtifact, isMalicious: e.target.checked})}
                    className="rounded"
                    data-testid="checkbox-malicious"
                  />
                  <label htmlFor="isMalicious" className="text-sm font-medium">Mark as Malicious</label>
                </div>
              </div>
            )}

            <DialogFooter>
              <Button variant="outline" onClick={() => setEditingArtifact(null)}>
                Cancel
              </Button>
              <Button 
                onClick={handleSaveArtifact}
                disabled={updateArtifactMutation.isPending}
                data-testid="button-save-artifact"
              >
                {updateArtifactMutation.isPending ? "Saving..." : "Save Changes"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    </RoleGuard>
  );
}
