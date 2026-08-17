import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useRole } from "@/hooks/useRole";
import { useQuery, useMutation } from "@tanstack/react-query";
import { apiJson, queryClient, apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import SIEMNavigation from "@/components/SIEMNavigation";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { NumberInput } from "@/components/ui/number-input";
import { Textarea } from "@/components/ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Slider } from "@/components/ui/slider";
import {
  Network, Globe, Mail, Hash, User, Shield, Activity, Brain,
  Settings, Play, Filter, ChevronDown, ChevronRight, Loader2
} from "lucide-react";

interface EntityProfile {
  id: string;
  entityType: string;
  normalizedValue: string;
  displayName: string;
  riskScore: number;
  riskLevel: string;
  confidence: number;
  totalSightings: number;
  firstSeen: string;
  lastSeen: string;
  status: string;
  tenantId: string;
  mlSummary?: string;
  sourceSummary?: any;
  tags?: string[];
}

interface EntitySighting {
  id: string;
  entityProfileId: string;
  sourceType: string;
  sourceId: string;
  context: string;
  confidence: number;
  severity: string;
  // Server returns raw entity_sightings rows; the timestamp column is `seenAt`
  // (there is no `timestamp` column), so read seenAt or the date always rendered "—".
  seenAt: string;
}

interface EntityStats {
  totalProfiles: number;
  byRiskLevel: { critical: number; high: number; medium: number; low: number; info: number };
  avgRiskScore: number;
  aiEnrichedCount: number;
  profiledEntities: number;
}

interface EntityProfilingConfig {
  id: string;
  entityType: string;
  isEnabled: boolean;
  enabledSources: Record<string, boolean>;
  weights: Record<string, number>;
  riskThresholds: { low: number; medium: number; high: number; critical: number };
  minSightingsForProfile: number;
  aiEnriched: boolean;
  customPromptSuffix: string;
}

const ENTITY_TYPES = [
  "ip_address", "domain", "url", "file_hash", "email", "user_account", "hostname", "process"
];

const SOURCE_KEYS = [
  "offense_artifacts", "ioc_entries", "security_logs", "ai_insights", "ueba_anomalies", "ueba_profiles"
];

const entityTypeIcons: Record<string, typeof Network> = {
  ip_address: Network,
  domain: Globe,
  url: Globe,
  file_hash: Hash,
  email: Mail,
  user_account: User,
  hostname: Network,
  process: Activity,
};

const getRiskColor = (level: string) => {
  switch (level) {
    case "critical": return "bg-red-600 text-white";
    case "high": return "bg-orange-600 text-white";
    case "medium": return "bg-yellow-600 text-gray-900";
    case "low": return "bg-green-600 text-white";
    default: return "bg-gray-600 text-white";
  }
};

const getScoreColor = (score: number) => {
  if (score >= 80) return "text-red-400";
  if (score >= 60) return "text-orange-400";
  if (score >= 40) return "text-yellow-400";
  return "text-green-400";
};

const getStatusBadge = (status: string) => {
  switch (status) {
    case "active": return "bg-blue-900/30 text-blue-400 border-blue-500/30";
    case "resolved": return "bg-green-900/30 text-green-400 border-green-500/30";
    case "watchlisted": return "bg-purple-900/30 text-purple-400 border-purple-500/30";
    case "whitelisted": return "bg-gray-700/30 text-gray-400 border-gray-500/30";
    default: return "bg-gray-700/30 text-gray-400 border-gray-500/30";
  }
};

function EntityProfilesTab() {
  const { toast } = useToast();
  // Aggregate + status changes are analyst-gated server-side; disable for a
  // read-only viewer so the control shows a reason instead of 403ing on click.
  const { canWrite } = useRole();
  const writeGate = canWrite ? undefined : "This action requires an analyst role";
  const [entityTypeFilter, setEntityTypeFilter] = useState("");
  const [riskLevelFilter, setRiskLevelFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  // Server-side pagination: a large estate can hold far more profiles than one
  // page, and the old unbounded fetch both shipped every row and capped at 500.
  const PROFILES_PAGE_SIZE = 25;
  const [profilePage, setProfilePage] = useState(0);
  useEffect(() => { setProfilePage(0); }, [entityTypeFilter, riskLevelFilter, statusFilter]);

  const queryParams = new URLSearchParams();
  if (entityTypeFilter && entityTypeFilter !== "all") queryParams.set("entityType", entityTypeFilter);
  if (riskLevelFilter && riskLevelFilter !== "all") queryParams.set("riskLevel", riskLevelFilter);
  if (statusFilter && statusFilter !== "all") queryParams.set("status", statusFilter);
  queryParams.set("limit", String(PROFILES_PAGE_SIZE));
  queryParams.set("offset", String(profilePage * PROFILES_PAGE_SIZE));
  const qs = queryParams.toString();

  const { data: stats } = useQuery<EntityStats>({
    queryKey: ["/api/entity-profiling/stats"],
  });

  const { data: profilesResult, isLoading, isError: profilesError } = useQuery<{ items: EntityProfile[]; total: number }>({
    queryKey: ["/api/entity-profiles", qs],
    queryFn: async () => {
      const res = await apiRequest(`/api/entity-profiles?${qs}`, "GET");
      const items = await res.json();
      const total = parseInt(res.headers.get("X-Total-Count") || "0", 10);
      return {
        items: Array.isArray(items) ? items : [],
        total: Number.isFinite(total) ? total : (Array.isArray(items) ? items.length : 0),
      };
    },
    placeholderData: (prev) => prev, // keep the page visible while the next loads
  });
  const profiles = profilesResult?.items ?? [];
  const totalProfiles = profilesResult?.total ?? 0;
  const totalProfilePages = Math.max(1, Math.ceil(totalProfiles / PROFILES_PAGE_SIZE));

  const { data: sightingsData = [] } = useQuery<EntitySighting[]>({
    queryKey: ["/api/entity-profiles", expandedId, "sightings"],
    queryFn: async () => {
      const res = await fetch(`/api/entity-profiles/${expandedId}/sightings`, { credentials: "include" });
      if (!res.ok) throw new Error(`${res.status}: ${res.statusText}`);
      return res.json();
    },
    enabled: !!expandedId,
  });
  const sightings = Array.isArray(sightingsData) ? sightingsData : [];

  const aggregateMutation = useMutation({
    mutationFn: () => apiJson("/api/entity-profiling/aggregate", "POST"),
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/entity-profiles"] });
      queryClient.invalidateQueries({ queryKey: ["/api/entity-profiling/stats"] });
      toast({ title: "Aggregation Complete", description: data?.message || "Entity profiles have been updated." });
    },
    onError: (err: any) => {
      toast({ title: "Aggregation Failed", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const updateStatusMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      apiJson(`/api/entity-profiles/${id}`, "PATCH", { status }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/entity-profiles"] });
      queryClient.invalidateQueries({ queryKey: ["/api/entity-profiling/stats"] });
      toast({ title: "Status Updated" });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <Card className="bg-gray-900 border-gray-800">
          <CardContent className="p-4">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-cyan-400" />
              <div>
                <p className="text-2xl font-bold text-gray-100">{stats?.totalProfiles ?? 0}</p>
                <p className="text-xs text-gray-400">Total Profiles</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card className="bg-gray-900 border-gray-800">
          <CardContent className="p-4">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-red-400" />
              <div>
                <p className="text-2xl font-bold text-red-400">{stats?.byRiskLevel?.critical ?? 0}</p>
                <p className="text-xs text-gray-400">Critical</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card className="bg-gray-900 border-gray-800">
          <CardContent className="p-4">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-orange-400" />
              <div>
                <p className="text-2xl font-bold text-orange-400">{stats?.byRiskLevel?.high ?? 0}</p>
                <p className="text-xs text-gray-400">High</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card className="bg-gray-900 border-gray-800">
          <CardContent className="p-4">
            <div className="flex items-center gap-2">
              <Brain className="h-4 w-4 text-purple-400" />
              <div>
                <p className="text-2xl font-bold text-purple-400">{stats?.aiEnrichedCount ?? 0}</p>
                <p className="text-xs text-gray-400">AI-Enriched</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card className="bg-gray-900 border-gray-800">
          <CardContent className="p-4">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-blue-400" />
              <div>
                <p className="text-2xl font-bold text-blue-400">{stats?.avgRiskScore?.toFixed(1) ?? "0.0"}</p>
                <p className="text-xs text-gray-400">Avg Risk</p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <Filter className="h-4 w-4 text-gray-400" />
        <Select value={entityTypeFilter} onValueChange={setEntityTypeFilter}>
          <SelectTrigger className="w-40 bg-gray-900 border-gray-700 text-gray-100">
            <SelectValue placeholder="Entity Type" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All Types</SelectItem>
            {ENTITY_TYPES.map(t => (
              <SelectItem key={t} value={t}>{t.replace(/_/g, " ")}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={riskLevelFilter} onValueChange={setRiskLevelFilter}>
          <SelectTrigger className="w-36 bg-gray-900 border-gray-700 text-gray-100">
            <SelectValue placeholder="Risk Level" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All Levels</SelectItem>
            <SelectItem value="critical">Critical</SelectItem>
            <SelectItem value="high">High</SelectItem>
            <SelectItem value="medium">Medium</SelectItem>
            <SelectItem value="low">Low</SelectItem>
          </SelectContent>
        </Select>
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger className="w-36 bg-gray-900 border-gray-700 text-gray-100">
            <SelectValue placeholder="Status" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All Statuses</SelectItem>
            <SelectItem value="active">Active</SelectItem>
            <SelectItem value="resolved">Resolved</SelectItem>
            <SelectItem value="watchlisted">Watchlisted</SelectItem>
            <SelectItem value="whitelisted">Whitelisted</SelectItem>
          </SelectContent>
        </Select>
        <Button
          onClick={() => aggregateMutation.mutate()}
          disabled={aggregateMutation.isPending || !canWrite}
          title={writeGate}
          className="bg-cyan-600 hover:bg-cyan-700 text-white ml-auto"
        >
          {aggregateMutation.isPending ? (
            <Loader2 className="h-4 w-4 mr-2 animate-spin" />
          ) : (
            <Play className="h-4 w-4 mr-2" />
          )}
          Run Aggregation
        </Button>
      </div>

      <Card className="bg-gray-900 border-gray-800">
        <CardContent className="p-0">
          {isLoading ? (
            <div className="flex items-center justify-center py-16">
              <Loader2 className="h-6 w-6 animate-spin text-cyan-400" />
            </div>
          ) : profilesError ? (
            <div className="text-center py-16 text-red-500">
              <p>Failed to load entity profiles. Please refresh the page.</p>
            </div>
          ) : profiles.length === 0 ? (
            <div className="text-center py-16 text-gray-400">
              <Shield className="h-10 w-10 mx-auto mb-3 opacity-50" />
              <p>No entity profiles found. Run aggregation to discover entities.</p>
            </div>
          ) : (
            <div className="divide-y divide-gray-800">
              {profiles.map((profile) => {
                const Icon = entityTypeIcons[profile.entityType] || Network;
                const isExpanded = expandedId === profile.id;
                return (
                  <div key={profile.id}>
                    <div
                      className="flex items-center gap-4 px-4 py-3 hover:bg-gray-800/50 cursor-pointer transition-colors"
                      onClick={() => setExpandedId(isExpanded ? null : profile.id)}
                    >
                      {isExpanded ? (
                        <ChevronDown className="h-4 w-4 text-gray-500 dark:text-gray-400 shrink-0" />
                      ) : (
                        <ChevronRight className="h-4 w-4 text-gray-500 dark:text-gray-400 shrink-0" />
                      )}
                      <div className="flex items-center gap-2 w-32 shrink-0">
                        <Icon className="h-4 w-4 text-cyan-400" />
                        <span className="text-xs text-gray-400">{profile.entityType.replace(/_/g, " ")}</span>
                      </div>
                      <span className="text-sm text-gray-100 font-mono flex-1 truncate">{profile.normalizedValue}</span>
                      <span className={`text-sm font-bold w-12 text-right ${getScoreColor(profile.riskScore)}`}>
                        {profile.riskScore?.toFixed(0) ?? 0}
                      </span>
                      <Badge className={`${getRiskColor(profile.riskLevel)} text-xs w-20 justify-center`}>
                        {profile.riskLevel}
                      </Badge>
                      <span className="text-xs text-gray-400 w-16 text-center">{profile.totalSightings} hits</span>
                      <span className="text-xs text-gray-500 dark:text-gray-400 w-20 hidden lg:block">
                        {profile.firstSeen && !isNaN(new Date(profile.firstSeen).getTime()) ? new Date(profile.firstSeen).toLocaleDateString() : "—"}
                      </span>
                      <span className="text-xs text-gray-500 dark:text-gray-400 w-20 hidden lg:block">
                        {profile.lastSeen && !isNaN(new Date(profile.lastSeen).getTime()) ? new Date(profile.lastSeen).toLocaleDateString() : "—"}
                      </span>
                      <Badge variant="outline" className={`${getStatusBadge(profile.status)} text-xs w-24 justify-center`}>
                        {profile.status}
                      </Badge>
                      <span className="text-xs text-gray-500 dark:text-gray-400 w-40 truncate hidden xl:block">
                        {profile.mlSummary || "—"}
                      </span>
                    </div>
                    {isExpanded && (
                      <div className="bg-gray-950 border-t border-gray-800 px-8 py-4 space-y-3">
                        <div className="flex items-center gap-2 mb-3">
                          <span className="text-xs text-gray-400">Change status:</span>
                          {["active", "resolved", "watchlisted", "whitelisted"].map(s => (
                            <Button
                              key={s}
                              size="sm"
                              variant={profile.status === s ? "default" : "outline"}
                              className={profile.status === s ? "bg-cyan-600 text-white text-xs h-7" : "text-xs h-7 border-gray-700 text-gray-300"}
                              onClick={(e) => { e.stopPropagation(); updateStatusMutation.mutate({ id: profile.id, status: s }); }}
                              disabled={updateStatusMutation.isPending || !canWrite}
                              title={writeGate}
                            >
                              {s}
                            </Button>
                          ))}
                        </div>
                        {sightings.length === 0 ? (
                          <p className="text-xs text-gray-500 dark:text-gray-400">No sightings recorded.</p>
                        ) : (
                          <div className="space-y-2">
                            <p className="text-xs text-gray-400 font-medium">Sightings ({sightings.length})</p>
                            {sightings.map((s) => (
                              <div key={s.id} className="flex items-center gap-4 text-xs bg-gray-900 rounded px-3 py-2">
                                <Badge variant="outline" className="border-gray-700 text-gray-300 shrink-0">{s.sourceType}</Badge>
                                <span className="text-gray-400 w-24 truncate">{s.sourceId}</span>
                                <span className="text-gray-300 flex-1 truncate">{s.context}</span>
                                <span className="text-gray-400 w-12">conf: {(s.confidence ?? 0).toFixed(0)}%</span>
                                <Badge className={`${getRiskColor(s.severity)} text-xs`}>{s.severity}</Badge>
                                <span className="text-gray-500 dark:text-gray-400 w-20">{s.seenAt && !isNaN(new Date(s.seenAt).getTime()) ? new Date(s.seenAt).toLocaleDateString() : "—"}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {/* Server-side pagination — page through the full filtered set. */}
          {totalProfiles > 0 && (
            <div className="flex items-center justify-between border-t border-gray-200 dark:border-gray-700 pt-4 mt-4">
              <p className="text-sm text-muted-foreground">
                Showing {profilePage * PROFILES_PAGE_SIZE + 1}–{Math.min((profilePage + 1) * PROFILES_PAGE_SIZE, totalProfiles)} of {totalProfiles.toLocaleString()}
              </p>
              <div className="flex items-center gap-2">
                <Button variant="outline" size="sm" disabled={profilePage === 0 || isLoading}
                  onClick={() => setProfilePage((p) => Math.max(0, p - 1))}>Previous</Button>
                <span className="text-sm text-muted-foreground">
                  Page {profilePage + 1} of {totalProfilePages.toLocaleString()}
                </span>
                <Button variant="outline" size="sm" disabled={profilePage + 1 >= totalProfilePages || isLoading}
                  onClick={() => setProfilePage((p) => p + 1)}>Next</Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function ConfigurationTab() {
  const { toast } = useToast();
  const { data: configsData = [] } = useQuery<EntityProfilingConfig[]>({
    queryKey: ["/api/entity-profiling-configs"],
  });
  const configs = Array.isArray(configsData) ? configsData : [];

  const configMap = new Map(configs.map(c => [c.entityType, c]));

  const createConfigMutation = useMutation({
    mutationFn: (entityType: string) =>
      apiJson("/api/entity-profiling-configs", "POST", {
        entityType,
        isEnabled: true,
        enabledSources: Object.fromEntries(SOURCE_KEYS.map(k => [k, true])),
        weights: Object.fromEntries(SOURCE_KEYS.map(k => [k, 1.0])),
        riskThresholds: { low: 25, medium: 50, high: 75, critical: 90 },
        minSightingsForProfile: 2,
        aiEnriched: false,
        customPromptSuffix: "",
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/entity-profiling-configs"] });
      toast({ title: "Configuration Created" });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {ENTITY_TYPES.map(entityType => {
        const config = configMap.get(entityType);
        const Icon = entityTypeIcons[entityType] || Network;

        if (!config) {
          return (
            <Card key={entityType} className="bg-gray-900 border-gray-800">
              <CardHeader className="pb-3">
                <CardTitle className="text-sm text-gray-300 flex items-center gap-2">
                  <Icon className="h-4 w-4 text-cyan-400" />
                  {entityType.replace(/_/g, " ")}
                </CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-xs text-gray-500 dark:text-gray-400 mb-3">No configuration found for this entity type.</p>
                <Button
                  size="sm"
                  onClick={() => createConfigMutation.mutate(entityType)}
                  disabled={createConfigMutation.isPending}
                  className="bg-cyan-600 hover:bg-cyan-700 text-white"
                >
                  <Settings className="h-3 w-3 mr-1" />
                  Configure
                </Button>
              </CardContent>
            </Card>
          );
        }

        return <ConfigCard key={entityType} config={config} Icon={Icon} />;
      })}
    </div>
  );
}

function ConfigCard({ config, Icon }: { config: EntityProfilingConfig; Icon: typeof Network }) {
  const { toast } = useToast();
  const [localConfig, setLocalConfig] = useState(config);

  // The card keeps a draft copy; without this it stays pinned to the first render's
  // props and shows stale values after a refetch (or another admin's save).
  useEffect(() => {
    setLocalConfig(config);
  }, [config]);

  const updateMutation = useMutation({
    mutationFn: (data: Partial<EntityProfilingConfig>) =>
      apiJson(`/api/entity-profiling-configs/${config.id}`, "PATCH", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/entity-profiling-configs"] });
      toast({ title: "Configuration Saved" });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const handleSave = () => {
    updateMutation.mutate({
      isEnabled: localConfig.isEnabled,
      enabledSources: localConfig.enabledSources,
      weights: localConfig.weights,
      riskThresholds: localConfig.riskThresholds,
      minSightingsForProfile: localConfig.minSightingsForProfile,
      aiEnriched: localConfig.aiEnriched,
      customPromptSuffix: localConfig.customPromptSuffix,
    });
  };

  return (
    <Card className="bg-gray-900 border-gray-800">
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between">
          <CardTitle className="text-sm text-gray-300 flex items-center gap-2">
            <Icon className="h-4 w-4 text-cyan-400" />
            {config.entityType.replace(/_/g, " ")}
          </CardTitle>
          <Switch
            checked={localConfig.isEnabled}
            onCheckedChange={(checked) => setLocalConfig(prev => ({ ...prev, isEnabled: checked }))}
          />
        </div>
      </CardHeader>
      <CardContent className="space-y-4 text-xs">
        <div>
          <p className="text-gray-400 mb-2 font-medium">Sources & Weights</p>
          <div className="space-y-2">
            {SOURCE_KEYS.map(src => (
              <div key={src} className="flex items-center gap-3">
                <Switch
                  checked={localConfig.enabledSources?.[src] ?? false}
                  onCheckedChange={(checked) =>
                    setLocalConfig(prev => ({ ...prev, enabledSources: { ...prev.enabledSources, [src]: checked } }))
                  }
                  className="scale-75"
                />
                <span className="text-gray-400 w-28 truncate">{src.replace(/_/g, " ")}</span>
                <Slider
                  value={[localConfig.weights?.[src] ?? 1.0]}
                  min={0}
                  max={3}
                  step={0.1}
                  className="flex-1"
                  onValueChange={([val]) =>
                    setLocalConfig(prev => ({ ...prev, weights: { ...prev.weights, [src]: val } }))
                  }
                />
                <span className="text-gray-500 dark:text-gray-400 w-8 text-right">{(localConfig.weights?.[src] ?? 1.0).toFixed(1)}</span>
              </div>
            ))}
          </div>
        </div>

        <div>
          <p className="text-gray-400 mb-2 font-medium">Risk Thresholds</p>
          <div className="grid grid-cols-4 gap-2">
            {(["low", "medium", "high", "critical"] as const).map(level => (
              <div key={level}>
                <label className="text-gray-500 dark:text-gray-400 capitalize block mb-1">{level}</label>
                <NumberInput
                  value={localConfig.riskThresholds?.[level] ?? 0}
                  onValueChange={(v) =>
                    setLocalConfig(prev => ({
                      ...prev,
                      riskThresholds: { ...prev.riskThresholds, [level]: v },
                    }))
                  }
                  fallback={{ low: 25, medium: 50, high: 75, critical: 90 }[level]}
                  className="bg-gray-800 border-gray-700 text-gray-100 h-8 text-xs"
                />
              </div>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-4">
          <div className="flex-1">
            <label className="text-gray-500 dark:text-gray-400 block mb-1">Min Sightings</label>
            <NumberInput
              value={localConfig.minSightingsForProfile ?? 2}
              onValueChange={(v) => setLocalConfig(prev => ({ ...prev, minSightingsForProfile: v }))}
              fallback={2}
              className="bg-gray-800 border-gray-700 text-gray-100 h-8 text-xs"
            />
          </div>
          <div className="flex items-center gap-2 pt-4">
            <Brain className="h-3 w-3 text-purple-400" />
            <span className="text-gray-400">AI Enrichment</span>
            <Switch
              checked={localConfig.aiEnriched ?? false}
              onCheckedChange={(checked) => setLocalConfig(prev => ({ ...prev, aiEnriched: checked }))}
            />
          </div>
        </div>

        <div>
          <label className="text-gray-500 dark:text-gray-400 block mb-1">Custom Prompt Suffix</label>
          <Textarea
            value={localConfig.customPromptSuffix ?? ""}
            onChange={(e) => setLocalConfig(prev => ({ ...prev, customPromptSuffix: e.target.value }))}
            className="bg-gray-800 border-gray-700 text-gray-100 text-xs min-h-[60px]"
            placeholder="Additional context for AI enrichment..."
          />
        </div>

        <Button
          size="sm"
          onClick={handleSave}
          disabled={updateMutation.isPending}
          className="bg-cyan-600 hover:bg-cyan-700 text-white w-full"
        >
          {updateMutation.isPending ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : null}
          Save Configuration
        </Button>
      </CardContent>
    </Card>
  );
}

export default function EntityProfilingPage() {
  // The Configuration tab creates/updates profiling configs via POST/PATCH
  // /api/entity-profiling-configs, both requireAdmin. The page admits analysts, so
  // show the config tab only to admins — otherwise an analyst opens it and every
  // "Save Configuration" click 403s.
  const { isAdmin } = useRole();
  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
        <SIEMNavigation title="ML Entity Profiling" icon={Brain} backTo="/" />

        <div className="container mx-auto px-4 sm:px-6 lg:px-8 py-6">
          <Tabs defaultValue="profiles" className="space-y-4">
            <TabsList className="bg-gray-100 dark:bg-gray-900 border border-gray-200 dark:border-gray-800">
              <TabsTrigger value="profiles" className="text-gray-700 dark:text-gray-300 data-[state=active]:bg-cyan-600 data-[state=active]:text-white">
                <Shield className="h-4 w-4 mr-2" />
                Entity Profiles
              </TabsTrigger>
              {isAdmin && (
                <TabsTrigger value="configuration" className="text-gray-700 dark:text-gray-300 data-[state=active]:bg-cyan-600 data-[state=active]:text-white">
                  <Settings className="h-4 w-4 mr-2" />
                  Configuration
                </TabsTrigger>
              )}
            </TabsList>

            <TabsContent value="profiles">
              <EntityProfilesTab />
            </TabsContent>

            {isAdmin && (
              <TabsContent value="configuration">
                <ConfigurationTab />
              </TabsContent>
            )}
          </Tabs>
        </div>
      </div>
    </RoleGuard>
  );
}
