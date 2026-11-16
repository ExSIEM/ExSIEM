import { useState, useEffect, useMemo } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useAuth } from "@/hooks/useAuth";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { NETWORK_ASSET_TYPES } from "@shared/vocabularies";
import { Badge } from "@/components/ui/badge";
import { useToast } from "@/hooks/use-toast";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { apiJson, apiUpload } from "@/lib/queryClient";
import { isUnauthorizedError } from "@/lib/authUtils";
import {
  Network,
  Server,
  Router,
  Shield,
  Globe,
  Wifi,
  Monitor,
  Plus,
  Edit,
  Trash2,
  ChevronDown,
  ChevronRight,
  ArrowLeft,
  MapPin,
  Activity,
  Upload,
  FileText,
  Download,
  AlertCircle,
  CheckCircle
} from "lucide-react";
import { useLocation } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";

interface NetworkSegment {
  id: string;
  name: string;
  description: string;
  cidr: string;
  vlanId?: number;
  // Must match the network_segments schema enums (shared/schema.ts). segmentType
  // is NOT NULL with no default — the create form must send it or the insert 400s.
  segmentType: "dmz" | "internal" | "guest" | "management" | "production" | "development" | "iot";
  securityZone: "trusted" | "untrusted" | "restricted" | "public" | "guest";
  parentId?: string;
  createdAt: string;
  updatedAt: string;
}

interface NetworkAsset {
  id: string;
  name: string;
  ipAddress: string;
  macAddress?: string;
  assetType: string;
  operatingSystem?: string;
  segmentId: string;
  status: "active" | "inactive" | "maintenance" | "decommissioned";
  lastSeen: string;
  // 0-100, joined out of asset_risk_scores by /api/network-assets — NOT 0-10.
  riskScore?: number;
  riskCategory?: "critical" | "high" | "medium" | "low" | "minimal";
  aiAnalyzed?: boolean;
  createdAt: string;
  updatedAt: string;
}

// The asset risk score is 0-100 (assetRiskEngine), joined in by
// /api/network-assets. Every use here previously read it as 0-10 — `riskScore > 7`
// for "high risk" and a `Risk: {n}/10` label — so once the engine had scored an
// asset at all, it counted as high risk and rendered a red "100/10" badge. Band on
// the engine's own riskCategory instead of re-deriving a threshold from the number.
function isHighRiskAsset(a: NetworkAsset): boolean {
  return a.riskCategory === "critical" || a.riskCategory === "high";
}

export default function NetworkHierarchy({ embedded = false }: { embedded?: boolean }) {
  const [, navigate] = useLocation();
  const { user } = useAuth();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [expandedSegments, setExpandedSegments] = useState<Set<string>>(new Set());
  const [showSegmentForm, setShowSegmentForm] = useState(false);
  const [showAssetForm, setShowAssetForm] = useState(false);
  const [showCsvImport, setShowCsvImport] = useState(false);
  const [editingSegment, setEditingSegment] = useState<NetworkSegment | null>(null);
  const [editingAsset, setEditingAsset] = useState<NetworkAsset | null>(null);
  const [selectedSegmentId, setSelectedSegmentId] = useState<string>("");
  const [csvFile, setCsvFile] = useState<File | null>(null);
  const [importResult, setImportResult] = useState<{ success: number; failed: number; errors: string[]; message: string } | null>(null);
  const [importType, setImportType] = useState<"segments" | "assets">("segments");
  const [showAssetList, setShowAssetList] = useState(false);
  const [assetListFilter, setAssetListFilter] = useState<"all" | "online" | "high-risk" | "segments">("all");

  // Auth is enforced globally in App.tsx (this route only mounts when
  // authenticated). The old `if (!user) → /api/login` effect fired during the
  // auth-loading window and bounced the page — removed.

  const { data: segments = [], isLoading: segmentsLoading, isError: segmentsError } = useQuery<NetworkSegment[]>({
    queryKey: ["/api/network-segments"],
    retry: false,
  });

  const { data: assets = [], isLoading: assetsLoading, isError: assetsError } = useQuery<NetworkAsset[]>({
    queryKey: ["/api/network-assets"],
    retry: false,
  });

  // The four tiles are estate-wide and must NOT be folded over `segments` /
  // `assets` — those lists cap at 500 and 1000 respectively, so the totals
  // topped out there and "Online" / "High Risk" counted only within the 1000
  // most recently created assets. Counted in SQL instead. highRiskAssets is
  // null until the risk-scoring engine has run at least once.
  const { data: netSummary } = useQuery<{
    segments: number; totalAssets: number; onlineAssets: number;
    riskCategoryCounts: Record<string, number> | null;
  }>({
    queryKey: ["/api/network-hierarchy/summary"],
    retry: false,
  });

  // The server returns a plain per-category tally and makes NO judgement about
  // which categories count as high risk — that decision stays here, in the one
  // shared predicate the badges and the filter also use, so there is a single
  // definition of the banding rather than a copy of it in SQL. The predicate
  // takes an asset, so it is applied to a minimal object carrying the only field
  // it reads. Undefined (not 0) until the scoring engine has produced a tally,
  // so the tile shows a dash rather than claiming "no risky assets".
  const highRiskAssets = netSummary?.riskCategoryCounts
    ? Object.entries(netSummary.riskCategoryCounts)
        .filter(([category]) => isHighRiskAsset({ riskCategory: category } as NetworkAsset))
        .reduce((n, [, count]) => n + count, 0)
    : undefined;

  const createSegmentMutation = useMutation({
    mutationFn: async (segmentData: any) => {
      return apiJson("/api/network-segments", "POST", segmentData);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/network-segments"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/network-hierarchy/summary"] });
      setShowSegmentForm(false);
      setEditingSegment(null);
      toast({
        title: "Success",
        description: "Network segment created successfully",
      });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({
          title: "Unauthorized",
          description: "You are logged out. Logging in again...",
          variant: "destructive",
        });
        setTimeout(() => {
          window.location.href = "/api/login";
        }, 500);
        return;
      }
      toast({
        title: "Error",
        description: error?.message || "Failed to create network segment",
        variant: "destructive",
      });
    },
  });

  const updateSegmentMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: any }) => {
      return apiJson(`/api/network-segments/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/network-segments"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/network-hierarchy/summary"] });
      setShowSegmentForm(false);
      setEditingSegment(null);
      toast({ title: "Success", description: "Network segment updated successfully" });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({ title: "Unauthorized", description: "You are logged out. Logging in again...", variant: "destructive" });
        setTimeout(() => { window.location.href = "/api/login"; }, 500);
        return;
      }
      toast({ title: "Error", description: error?.message || "Failed to update network segment", variant: "destructive" });
    },
  });

  const createAssetMutation = useMutation({
    mutationFn: async (assetData: any) => {
      return apiJson("/api/network-assets", "POST", assetData);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/network-assets"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/network-hierarchy/summary"] });
      setShowAssetForm(false);
      setEditingAsset(null);
      toast({
        title: "Success",
        description: "Network asset created successfully",
      });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({
          title: "Unauthorized",
          description: "You are logged out. Logging in again...",
          variant: "destructive",
        });
        setTimeout(() => {
          window.location.href = "/api/login";
        }, 500);
        return;
      }
      toast({
        title: "Error",
        description: error?.message || "Failed to create network asset",
        variant: "destructive",
      });
    },
  });

  const updateAssetMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: any }) => {
      return apiJson(`/api/network-assets/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/network-assets"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/network-hierarchy/summary"] });
      setShowAssetForm(false);
      setEditingAsset(null);
      toast({
        title: "Success",
        description: "Network asset updated successfully",
      });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({
          title: "Unauthorized",
          description: "You are logged out. Logging in again...",
          variant: "destructive",
        });
        setTimeout(() => {
          window.location.href = "/api/login";
        }, 500);
        return;
      }
      toast({
        title: "Error",
        description: error?.message || "Failed to update network asset",
        variant: "destructive",
      });
    },
  });

  const csvImportMutation = useMutation({
    mutationFn: async ({ file, type }: { file: File; type: "segments" | "assets" }) => {
      const formData = new FormData();
      formData.append('file', file);
      const endpoint = type === "assets" ? '/api/network-assets/import-csv' : '/api/network-segments/import-csv';
      // apiUpload, not a hand-rolled fetch: it preserves the multipart framing
      // (apiRequest would JSON-stringify the FormData) while attaching the
      // selected tenant from one central place. Without that header the import
      // silently populates the caller's OWN inventory rather than the selected
      // workspace's (Build 50 audit, B50-UI-006).
      return await apiUpload<any>(endpoint, formData);
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["/api/network-segments"] });
      queryClient.invalidateQueries({ queryKey: ["/api/network-assets"] });
      // The four headline tiles read their own key; an import can change all four.
      void queryClient.invalidateQueries({ queryKey: ["/api/network-hierarchy/summary"] });
      setImportResult(data);
      setCsvFile(null);
      toast({
        title: "Import Complete",
        description: data.message,
      });
    },
    onError: (error: any) => {
      toast({
        title: "Import Failed",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const toggleSegmentExpansion = (segmentId: string) => {
    const newExpanded = new Set(expandedSegments);
    if (newExpanded.has(segmentId)) {
      newExpanded.delete(segmentId);
    } else {
      newExpanded.add(segmentId);
    }
    setExpandedSegments(newExpanded);
  };

  const getAssetIcon = (type: string) => {
    switch (type) {
      case "server": return Server;
      case "router": return Router;
      case "firewall": return Shield;
      case "workstation": return Monitor;
      case "switch": return Network;
      case "iot": return Wifi;
      case "mobile": return Globe;
      default: return Monitor;
    }
  };

  const getSecurityZoneColor = (zone: string) => {
    // Matches the network_segments.securityZone schema enum
    // (trusted/untrusted/restricted/public/guest). The old vocab
    // (dmz/internal/secure) never matched real rows → every badge went gray.
    switch (zone) {
      case "trusted": return "bg-green-100 text-green-600 dark:bg-green-900/20";
      case "restricted": return "bg-orange-100 text-orange-600 dark:bg-orange-900/20";
      case "untrusted": return "bg-red-100 text-red-600 dark:bg-red-900/20";
      case "public": return "bg-blue-100 text-blue-600 dark:bg-blue-900/20";
      case "guest": return "bg-purple-100 text-purple-600 dark:bg-purple-900/20";
      default: return "bg-muted text-muted-foreground";
    }
  };

  const getStatusColor = (status: string) => {
    // network_assets.status vocabulary is active/inactive/maintenance/decommissioned
    // (schema), not online/offline — so the dots always fell through to gray.
    switch (status) {
      case "active": return "bg-green-500";
      case "maintenance": return "bg-yellow-500";
      case "inactive": return "bg-red-500";
      case "decommissioned": return "bg-muted-foreground/60";
      default: return "bg-muted-foreground/60";
    }
  };

  const buildSegmentHierarchy = (segments: NetworkSegment[]): NetworkSegment[] => {
    const segmentMap = new Map<string, NetworkSegment & { children: NetworkSegment[] }>();
    const rootSegments: (NetworkSegment & { children: NetworkSegment[] })[] = [];

    // Initialize all segments with children array
    segments.forEach(segment => {
      segmentMap.set(segment.id, { ...segment, children: [] });
    });

    // Build hierarchy
    segments.forEach(segment => {
      const segmentWithChildren = segmentMap.get(segment.id)!;
      if (segment.parentId && segmentMap.has(segment.parentId)) {
        segmentMap.get(segment.parentId)!.children.push(segmentWithChildren);
      } else {
        rootSegments.push(segmentWithChildren);
      }
    });

    return rootSegments;
  };

  // Filtering all assets per segment on every render is O(segments × assets);
  // index by segmentId once per assets change instead.
  const assetsBySegment = useMemo(() => {
    const map = new Map<string, NetworkAsset[]>();
    for (const asset of assets) {
      const list = map.get(asset.segmentId);
      if (list) list.push(asset);
      else map.set(asset.segmentId, [asset]);
    }
    return map;
  }, [assets]);

  const hierarchicalSegments = useMemo(() => buildSegmentHierarchy(segments), [segments]);

  const renderSegmentTree = (segment: NetworkSegment & { children?: NetworkSegment[] }, level: number = 0) => {
    const segmentAssets = assetsBySegment.get(segment.id) ?? [];
    const isExpanded = expandedSegments.has(segment.id);
    const hasChildren = segment.children && segment.children.length > 0;
    const hasAssets = segmentAssets.length > 0;

    return (
      <div key={segment.id} style={{ marginLeft: `${Math.min(level, 8)}rem` }}>
        <Card className="mb-2">
          <CardContent className="p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center space-x-3">
                {(hasChildren || hasAssets) && (
                  <button
                    onClick={() => toggleSegmentExpansion(segment.id)}
                    className="p-1 hover:bg-muted rounded"
                  >
                    {isExpanded ? (
                      <ChevronDown className="h-4 w-4" />
                    ) : (
                      <ChevronRight className="h-4 w-4" />
                    )}
                  </button>
                )}
                <Network className="h-5 w-5 text-blue-600" />
                <div>
                  <h3 className="font-semibold text-foreground">{segment.name}</h3>
                  <div className="flex items-center space-x-2 mt-1">
                    <Badge variant="outline">{segment.cidr}</Badge>
                    <Badge className={getSecurityZoneColor(segment.securityZone)}>
                      {(segment.securityZone || 'unknown').toUpperCase()}
                    </Badge>
                    {segment.vlanId && (
                      <Badge variant="secondary">VLAN {segment.vlanId}</Badge>
                    )}
                  </div>
                </div>
              </div>
              <div className="flex space-x-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setSelectedSegmentId(segment.id);
                    setShowAssetForm(true);
                  }}
                >
                  <Plus className="h-3 w-3 mr-1" />
                  Add Asset
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setEditingSegment(segment);
                    setShowSegmentForm(true);
                  }}
                  aria-label={`Edit segment ${segment.name || ''}`.trim()}
                >
                  <Edit className="h-3 w-3" />
                </Button>
              </div>
            </div>

            {segment.description && (
              <p className="text-sm text-muted-foreground dark:text-muted-foreground mt-2">
                {segment.description}
              </p>
            )}
          </CardContent>
        </Card>

        {isExpanded && (
          <div className="ml-6 space-y-2">
            {/* Render child segments */}
            {segment.children?.map(child => renderSegmentTree(child, level + 1))}
            
            {/* Render assets in this segment */}
            {segmentAssets.map(asset => {
              const IconComponent = getAssetIcon(asset.assetType);
              return (
                <Card key={asset.id} className="border-l-4 border-l-blue-200">
                  <CardContent className="p-3">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-3">
                        <IconComponent className="h-4 w-4 text-muted-foreground" />
                        <div>
                          <h4 className="font-medium text-foreground">{asset.name}</h4>
                          <div className="flex items-center space-x-2 mt-1">
                            <span className="text-sm text-muted-foreground dark:text-muted-foreground">
                              {asset.ipAddress}
                            </span>
                            <div className={`w-2 h-2 rounded-full ${getStatusColor(asset.status)}`} />
                            <span className="text-xs text-muted-foreground capitalize">{asset.status}</span>
                            {typeof asset.riskScore === 'number' && (
                              <Badge
                                variant={isHighRiskAsset(asset) ? "destructive"
                                       : asset.riskCategory === 'medium' ? "default" : "secondary"}
                                title="Asset risk score, 0-100, over the last 30 days"
                              >
                                Risk {asset.riskScore}
                              </Badge>
                            )}
                          </div>
                        </div>
                      </div>
                      <div className="flex space-x-1">
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => {
                            setEditingAsset(asset);
                            setShowAssetForm(true);
                          }}
                          aria-label="Edit asset"
                          title="Edit asset"
                        >
                          <Edit className="h-3 w-3" />
                        </Button>
                      </div>
                    </div>
                    {asset.operatingSystem && (
                      <p className="text-xs text-muted-foreground mt-1">OS: {asset.operatingSystem}</p>
                    )}
                  </CardContent>
                </Card>
              );
            })}
          </div>
        )}
      </div>
    );
  };

  if (segmentsError || assetsError) {
    return (
      <div className="p-6">
        <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
          Failed to load network data. Please refresh the page.
        </div>
      </div>
    );
  }

  if (segmentsLoading || assetsLoading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mx-auto"></div>
          <p className="mt-4 text-muted-foreground dark:text-muted-foreground">Loading network hierarchy...</p>
        </div>
      </div>
    );
  }

  return (
    <div>
      {/* Header */}
      <header className="border-b border-border bg-background/80 backdrop-blur shadow-sm">
        <div className={`container mx-auto px-4 py-4 flex items-center ${embedded ? "justify-end" : "justify-between"}`}>
          {!embedded && (<div className="flex items-center space-x-4">
            {/* Goes where it says (it was window.history.back() — the previous
                page, whatever that was, or out of the app in a fresh tab). */}
            <Button variant="ghost" size="sm" onClick={() => navigate("/")} data-testid="button-back-to-home">
              <ArrowLeft className="h-4 w-4 mr-2" />
              Back to Home
            </Button>
            <div className="flex items-center space-x-2">
              <Network className="h-8 w-8 text-blue-600" />
              <h1 className="text-2xl font-bold text-foreground">
                Network Hierarchy
              </h1>
            </div>
          </div>)}
          <div className="flex space-x-2">
            <Button 
              onClick={() => {
                setShowCsvImport(true);
                setImportResult(null);
              }}
              variant="outline"
              data-testid="button-import-csv"
            >
              <Upload className="h-4 w-4 mr-2" />
              Import CSV
            </Button>
            <Button 
              onClick={() => setShowAssetForm(true)}
              variant="outline"
            >
              <Plus className="h-4 w-4 mr-2" />
              Add Asset
            </Button>
            <Button 
              onClick={() => setShowSegmentForm(true)}
              className="bg-blue-600 hover:bg-blue-700 text-zinc-50"
            >
              <Plus className="h-4 w-4 mr-2" />
              Add Segment
            </Button>
          </div>
        </div>
      </header>

      <PageContainer wide>
        {/* Overview */}
        <div className="grid md:grid-cols-4 gap-4 mb-8">
          <Card 
            className="cursor-pointer hover:shadow-md transition-shadow"
            onClick={() => { setAssetListFilter("segments"); setShowAssetList(true); }}
            data-testid="card-network-segments"
          >
            <CardContent className="p-4">
              <div className="flex items-center space-x-2">
                <Network className="h-5 w-5 text-blue-600" />
                <div>
                  <p className="text-sm font-medium text-muted-foreground dark:text-foreground/80">Network Segments</p>
                  <p className="text-lg font-bold text-blue-600">{netSummary?.segments ?? "—"}</p>
                </div>
              </div>
            </CardContent>
          </Card>
          
          <Card 
            className="cursor-pointer hover:shadow-md transition-shadow"
            onClick={() => { setAssetListFilter("all"); setShowAssetList(true); }}
            data-testid="card-total-assets"
          >
            <CardContent className="p-4">
              <div className="flex items-center space-x-2">
                <Monitor className="h-5 w-5 text-green-600" />
                <div>
                  <p className="text-sm font-medium text-muted-foreground dark:text-foreground/80">Total Assets</p>
                  <p className="text-lg font-bold text-green-600">{netSummary?.totalAssets ?? "—"}</p>
                </div>
              </div>
            </CardContent>
          </Card>
          
          <Card 
            className="cursor-pointer hover:shadow-md transition-shadow"
            onClick={() => { setAssetListFilter("online"); setShowAssetList(true); }}
            data-testid="card-online-assets"
          >
            <CardContent className="p-4">
              <div className="flex items-center space-x-2">
                <Activity className="h-5 w-5 text-green-600" />
                <div>
                  <p className="text-sm font-medium text-muted-foreground dark:text-foreground/80">Online Assets</p>
                  <p className="text-lg font-bold text-green-600">
                    {netSummary?.onlineAssets ?? "—"}
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>
          
          <Card 
            className="cursor-pointer hover:shadow-md transition-shadow"
            onClick={() => { setAssetListFilter("high-risk"); setShowAssetList(true); }}
            data-testid="card-high-risk-assets"
          >
            <CardContent className="p-4">
              <div className="flex items-center space-x-2">
                <Shield className="h-5 w-5 text-orange-600" />
                <div>
                  <p className="text-sm font-medium text-muted-foreground dark:text-foreground/80">High Risk Assets</p>
                  <p className="text-lg font-bold text-orange-600">
                    {highRiskAssets ?? "—"}
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Network Hierarchy */}
        <div className="mb-8">
          <h3 className="text-lg font-semibold text-foreground mb-4">
            Network Topology
          </h3>
          
          {hierarchicalSegments.length > 0 ? (
            <div className="space-y-2">
              {hierarchicalSegments.map(segment => renderSegmentTree(segment))}
            </div>
          ) : (
            <Card className="text-center py-12">
              <CardContent>
                <Network className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
                <h3 className="text-lg font-semibold text-foreground mb-2">
                  No network segments configured
                </h3>
                <p className="text-muted-foreground dark:text-muted-foreground mb-4">
                  Create your first network segment to organize your infrastructure.
                </p>
                <Button onClick={() => setShowSegmentForm(true)}>
                  <Plus className="h-4 w-4 mr-2" />
                  Add Network Segment
                </Button>
              </CardContent>
            </Card>
          )}
        </div>
      </PageContainer>

      {/* Segment Form Modal */}
      {showSegmentForm && (
        <NetworkSegmentForm
          segment={editingSegment}
          segments={segments}
          onClose={() => {
            setShowSegmentForm(false);
            setEditingSegment(null);
          }}
          onSubmit={(data) => {
            if (editingSegment) {
              updateSegmentMutation.mutate({ id: editingSegment.id, data });
            } else {
              createSegmentMutation.mutate(data);
            }
          }}
          isSubmitting={createSegmentMutation.isPending || updateSegmentMutation.isPending}
        />
      )}

      {/* Asset Form Modal */}
      {showAssetForm && (
        <NetworkAssetForm
          asset={editingAsset}
          segments={segments}
          selectedSegmentId={selectedSegmentId}
          onClose={() => {
            setShowAssetForm(false);
            setEditingAsset(null);
            setSelectedSegmentId("");
          }}
          onSubmit={(data) => {
            if (editingAsset) {
              updateAssetMutation.mutate({ id: editingAsset.id, data });
            } else {
              createAssetMutation.mutate(data);
            }
          }}
          isSubmitting={createAssetMutation.isPending || updateAssetMutation.isPending}
        />
      )}

      {/* CSV Import Modal */}
      {showCsvImport && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
          <Card className="w-full max-w-lg mx-4 max-h-[90vh] overflow-y-auto">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Upload className="h-5 w-5" />
                Import from CSV
              </CardTitle>
              <CardDescription>
                Upload a CSV file to bulk import network segments or assets
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {!importResult ? (
                <>
                  <div>
                    <Label>Import Type</Label>
                    <div className="flex gap-2 mt-2">
                      <Button
                        variant={importType === "segments" ? "default" : "outline"}
                        size="sm"
                        onClick={() => setImportType("segments")}
                        data-testid="button-import-segments"
                      >
                        Network Segments
                      </Button>
                      <Button
                        variant={importType === "assets" ? "default" : "outline"}
                        size="sm"
                        onClick={() => setImportType("assets")}
                        data-testid="button-import-assets"
                      >
                        Assets
                      </Button>
                    </div>
                  </div>

                  <div className="border-2 border-dashed border-border rounded-lg p-6 text-center">
                    <input
                      type="file"
                      accept=".csv"
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        if (file) setCsvFile(file);
                      }}
                      className="hidden"
                      id="csv-file-input"
                      data-testid="input-csv-file"
                    />
                    <label htmlFor="csv-file-input" className="cursor-pointer">
                      <FileText className="h-12 w-12 mx-auto text-muted-foreground mb-2" />
                      {csvFile ? (
                        <p className="text-sm font-medium text-foreground">{csvFile.name}</p>
                      ) : (
                        <p className="text-sm text-muted-foreground dark:text-muted-foreground">
                          Click to select a CSV file or drag and drop
                        </p>
                      )}
                    </label>
                  </div>

                  <div className="bg-blue-50 dark:bg-blue-900/20 rounded-lg p-4 space-y-3">
                    <h4 className="font-medium text-blue-800 dark:text-blue-300 flex items-center gap-2">
                      <FileText className="h-4 w-4" />
                      {importType === "segments" ? "Segment" : "Asset"} CSV Format
                    </h4>
                    
                    {importType === "segments" ? (
                      <div className="space-y-2 text-sm text-blue-700 dark:text-blue-400">
                        <div>
                          <span className="font-medium">Required columns:</span>
                          <ul className="list-disc list-inside ml-2">
                            <li><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">name</code> - Segment name</li>
                            <li><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">cidr</code> - CIDR notation</li>
                          </ul>
                        </div>
                        <div>
                          <span className="font-medium">Optional:</span> security_zone, segment_type, vlan_id, description, parent_name
                        </div>
                      </div>
                    ) : (
                      <div className="space-y-2 text-sm text-blue-700 dark:text-blue-400">
                        <div>
                          <span className="font-medium">Required columns:</span>
                          <ul className="list-disc list-inside ml-2">
                            <li><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">name</code> - Asset name</li>
                            <li><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">asset_type</code> - Type (e.g., server, router, SIEM)</li>
                            <li><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">ip_address</code> - IP address</li>
                          </ul>
                        </div>
                        <div>
                          <span className="font-medium">Optional:</span> mac_address, hostname, operating_system, status, segment_name
                        </div>
                      </div>
                    )}

                    <Button
                      variant="outline"
                      size="sm"
                      className="w-full"
                      onClick={() => {
                        const sampleCsv = importType === "segments" 
                          ? `name,cidr,security_zone,segment_type,vlan_id,description,parent_name
Corporate HQ,10.0.0.0/8,trusted,internal,100,Main corporate network,
DMZ Servers,192.168.1.0/24,untrusted,dmz,200,Public-facing servers,Corporate HQ`
                          : `name,asset_type,ip_address,mac_address,hostname,operating_system,status,segment_name
Web Server 01,server,192.168.1.10,AA:BB:CC:DD:EE:01,web01.local,Ubuntu 22.04,online,DMZ Servers
QRADAR SIEM,SIEM,10.1.1.50,AA:BB:CC:DD:EE:02,qradar.local,RHEL 8,online,Corporate HQ
Core Router,router,10.0.0.1,AA:BB:CC:DD:EE:03,core-rtr.local,Cisco IOS,online,Corporate HQ`;
                        const blob = new Blob([sampleCsv], { type: 'text/csv' });
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = url;
                        a.download = importType === "segments" ? 'network_segments_template.csv' : 'network_assets_template.csv';
                        a.click();
                        URL.revokeObjectURL(url);
                      }}
                      data-testid="button-download-template"
                    >
                      <Download className="h-4 w-4 mr-2" />
                      Download Template
                    </Button>
                  </div>

                  <div className="flex justify-end gap-2">
                    <Button 
                      variant="outline" 
                      onClick={() => {
                        setShowCsvImport(false);
                        setCsvFile(null);
                      }}
                    >
                      Cancel
                    </Button>
                    <Button
                      onClick={() => csvFile && csvImportMutation.mutate({ file: csvFile, type: importType })}
                      disabled={!csvFile || csvImportMutation.isPending}
                      data-testid="button-upload-csv"
                    >
                      {csvImportMutation.isPending ? (
                        <>
                          <Activity className="h-4 w-4 mr-2 animate-spin" />
                          Importing...
                        </>
                      ) : (
                        <>
                          <Upload className="h-4 w-4 mr-2" />
                          Import {importType === "segments" ? "Segments" : "Assets"}
                        </>
                      )}
                    </Button>
                  </div>
                </>
              ) : (
                <div className="space-y-4">
                  <div className={`flex items-center gap-2 p-3 rounded-lg ${
                    importResult.failed === 0 
                      ? 'bg-green-50 dark:bg-green-900/20 text-green-800 dark:text-green-300'
                      : 'bg-yellow-50 dark:bg-yellow-900/20 text-yellow-800 dark:text-yellow-300'
                  }`}>
                    {importResult.failed === 0 ? (
                      <CheckCircle className="h-5 w-5" />
                    ) : (
                      <AlertCircle className="h-5 w-5" />
                    )}
                    <span className="font-medium">{importResult.message}</span>
                  </div>

                  <div className="grid grid-cols-2 gap-4">
                    <div className="bg-green-50 dark:bg-green-900/20 rounded-lg p-3 text-center">
                      <p className="text-2xl font-bold text-green-600">{importResult.success}</p>
                      <p className="text-sm text-green-700 dark:text-green-400">Created</p>
                    </div>
                    <div className="bg-red-50 dark:bg-red-900/20 rounded-lg p-3 text-center">
                      <p className="text-2xl font-bold text-red-600">{importResult.failed}</p>
                      <p className="text-sm text-red-700 dark:text-red-400">Failed</p>
                    </div>
                  </div>

                  {importResult.errors.length > 0 && (
                    <div className="bg-red-50 dark:bg-red-900/20 rounded-lg p-3">
                      <h4 className="font-medium text-red-800 dark:text-red-300 mb-2">Errors:</h4>
                      <ul className="text-sm text-red-700 dark:text-red-400 space-y-1 max-h-32 overflow-y-auto">
                        {importResult.errors.map((error, idx) => (
                          <li key={idx}>{error}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div className="flex justify-end">
                    <Button onClick={() => setShowCsvImport(false)} data-testid="button-close-import">
                      Close
                    </Button>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {/* Asset/Segment List Modal */}
      {showAssetList && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
          <Card className="w-full max-w-4xl mx-4 max-h-[80vh] overflow-hidden flex flex-col">
            <CardHeader className="flex-shrink-0">
              <CardTitle className="flex items-center justify-between">
                <span>
                  {assetListFilter === "segments" ? "Network Segments" : 
                   assetListFilter === "all" ? "All Assets" :
                   assetListFilter === "online" ? "Online Assets" : "High Risk Assets"}
                </span>
                <Button variant="ghost" size="sm" onClick={() => setShowAssetList(false)} aria-label="Close asset list">
                  &times;
                </Button>
              </CardTitle>
            </CardHeader>
            <CardContent className="overflow-y-auto flex-1">
              {assetListFilter === "segments" ? (
                <div className="space-y-2">
                  {segments.length === 0 ? (
                    <p className="text-muted-foreground text-center py-8">No network segments found</p>
                  ) : (
                    segments.map(segment => (
                      <div key={segment.id} className="p-3 border rounded-lg flex justify-between items-center">
                        <div>
                          <p className="font-medium">{segment.name}</p>
                          <p className="text-sm text-muted-foreground">{segment.cidr}</p>
                        </div>
                        <div className="flex items-center gap-2">
                          <Badge className={getSecurityZoneColor(segment.securityZone)}>
                            {segment.securityZone}
                          </Badge>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              setShowAssetList(false);
                              setEditingSegment(segment);
                              setShowSegmentForm(true);
                            }}
                            data-testid={`button-edit-segment-${segment.id}`}
                            aria-label="Edit segment"
                            title="Edit segment"
                          >
                            <Edit className="h-4 w-4" />
                          </Button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              ) : (
                <div className="space-y-2">
                  {(() => {
                    const filteredAssets = assetListFilter === "all" ? assets :
                      assetListFilter === "online" ? assets.filter(a => a.status === "active") :
                      assets.filter(isHighRiskAsset);
                    

                    if (filteredAssets.length === 0) {
                      return <p className="text-muted-foreground text-center py-8">No assets found</p>;
                    }

                    // Rendering thousands of asset rows locks up the modal — cap the list.
                    const rows = filteredAssets.slice(0, 200).map(asset => {
                      const IconComponent = getAssetIcon(asset.assetType);
                      return (
                        <div key={asset.id} className="p-3 border rounded-lg flex justify-between items-center">
                          <div className="flex items-center gap-3">
                            <IconComponent className="h-5 w-5 text-muted-foreground" />
                            <div>
                              <p className="font-medium">{asset.name}</p>
                              <p className="text-sm text-muted-foreground">{asset.ipAddress} - {asset.assetType}</p>
                            </div>
                          </div>
                          <div className="flex items-center gap-2">
                            <div className={`w-2 h-2 rounded-full ${getStatusColor(asset.status)}`} />
                            <span className="text-sm capitalize">{asset.status}</span>
                            {typeof asset.riskScore === 'number' && (
                              <Badge
                                variant={isHighRiskAsset(asset) ? "destructive"
                                       : asset.riskCategory === 'medium' ? "default" : "secondary"}
                                title="Asset risk score, 0-100, over the last 30 days"
                              >
                                Risk {asset.riskScore}
                              </Badge>
                            )}
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => {
                                setShowAssetList(false);
                                setEditingAsset(asset);
                                setShowAssetForm(true);
                              }}
                              data-testid={`button-edit-asset-${asset.id}`}
                              aria-label="Edit asset"
                              title="Edit asset"
                            >
                              <Edit className="h-4 w-4" />
                            </Button>
                          </div>
                        </div>
                      );
                    });

                    return (
                      <>
                        {rows}
                        {filteredAssets.length > 200 && (
                          <p className="text-sm text-muted-foreground text-center py-3">
                            Showing 200 of {filteredAssets.length} assets — refine your search
                          </p>
                        )}
                      </>
                    );
                  })()}
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}

// Network Segment Form Component
function NetworkSegmentForm({
  segment,
  segments,
  onClose,
  onSubmit,
  isSubmitting
}: {
  segment?: NetworkSegment | null;
  segments: NetworkSegment[];
  onClose: () => void;
  onSubmit: (data: any) => void;
  isSubmitting: boolean;
}) {
  const [formData, setFormData] = useState({
    name: segment?.name || "",
    description: segment?.description || "",
    cidr: segment?.cidr || "",
    vlanId: segment?.vlanId?.toString() || "",
    // segmentType is required by the schema (NOT NULL, no default); securityZone
    // must use the schema enum (trusted/untrusted/restricted/public/guest).
    segmentType: segment?.segmentType || "internal",
    securityZone: segment?.securityZone || "trusted",
    parentId: segment?.parentId || ""
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const submitData = {
      ...formData,
      vlanId: formData.vlanId ? parseInt(formData.vlanId) : undefined,
      parentId: (formData.parentId && formData.parentId !== "none") ? formData.parentId : undefined
    };
    onSubmit(submitData);
  };

  return (
    <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
      <Card className="w-full max-w-md mx-4">
        <CardHeader>
          <CardTitle>
            {segment ? "Edit Network Segment" : "Add Network Segment"}
          </CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <Label htmlFor="name">Segment Name</Label>
              <Input
                id="name"
                value={formData.name}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                placeholder="e.g., DMZ Network"
                required
              />
            </div>

            <div>
              <Label htmlFor="cidr">CIDR Block</Label>
              <Input
                id="cidr"
                value={formData.cidr}
                onChange={(e) => setFormData({ ...formData, cidr: e.target.value })}
                placeholder="e.g., 192.168.1.0/24"
                required
              />
            </div>

            <div>
              <Label htmlFor="segmentType">Segment Type</Label>
              <Select
                value={formData.segmentType}
                onValueChange={(value) => setFormData({ ...formData, segmentType: value as any })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="dmz">DMZ</SelectItem>
                  <SelectItem value="internal">Internal</SelectItem>
                  <SelectItem value="guest">Guest</SelectItem>
                  <SelectItem value="management">Management</SelectItem>
                  <SelectItem value="production">Production</SelectItem>
                  <SelectItem value="development">Development</SelectItem>
                  <SelectItem value="iot">IoT</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div>
              <Label htmlFor="securityZone">Security Zone</Label>
              <Select
                value={formData.securityZone}
                onValueChange={(value) => setFormData({ ...formData, securityZone: value as any })}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="trusted">Trusted</SelectItem>
                  <SelectItem value="untrusted">Untrusted</SelectItem>
                  <SelectItem value="restricted">Restricted</SelectItem>
                  <SelectItem value="public">Public</SelectItem>
                  <SelectItem value="guest">Guest</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div>
              <Label htmlFor="vlanId">VLAN ID (Optional)</Label>
              <Input
                id="vlanId"
                type="number"
                value={formData.vlanId}
                onChange={(e) => setFormData({ ...formData, vlanId: e.target.value })}
                placeholder="e.g., 100"
              />
            </div>

            <div>
              <Label htmlFor="parentId">Parent Segment (Optional)</Label>
              <Select 
                value={formData.parentId} 
                onValueChange={(value) => setFormData({ ...formData, parentId: value })}
              >
                <SelectTrigger>
                  <SelectValue placeholder="Select parent segment" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">No parent</SelectItem>
                  {segments.filter(s => s.id !== segment?.id).map(s => (
                    <SelectItem key={s.id} value={s.id}>{s.name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div>
              <Label htmlFor="description">Description (Optional)</Label>
              <Input
                id="description"
                value={formData.description}
                onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                placeholder="Brief description of this network segment"
              />
            </div>

            <div className="flex space-x-2 pt-4">
              <Button type="button" variant="outline" onClick={onClose} className="flex-1">
                Cancel
              </Button>
              <Button type="submit" disabled={isSubmitting} className="flex-1">
                {isSubmitting ? "Saving..." : segment ? "Update" : "Create"}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}

// Network Asset Form Component
function NetworkAssetForm({
  asset,
  segments,
  selectedSegmentId,
  onClose,
  onSubmit,
  isSubmitting
}: {
  asset?: NetworkAsset | null;
  segments: NetworkSegment[];
  selectedSegmentId?: string;
  onClose: () => void;
  onSubmit: (data: any) => void;
  isSubmitting: boolean;
}) {
  const [formData, setFormData] = useState({
    name: asset?.name || "",
    ipAddress: asset?.ipAddress || "",
    macAddress: asset?.macAddress || "",
    assetType: asset?.assetType || "",
    operatingSystem: asset?.operatingSystem || "",
    segmentId: asset?.segmentId || selectedSegmentId || "",
    // Default to the schema vocabulary (active/inactive/maintenance/decommissioned),
    // NOT "unknown"/online/offline — the whole page (getStatusColor, the "Online
    // Assets" count/filter which key on status === "active") reads the schema set, so
    // a form-written online/offline/unknown asset was never counted or colored.
    status: asset?.status || "active"
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const submitData = {
      ...formData,
      macAddress: formData.macAddress || undefined,
      operatingSystem: formData.operatingSystem || undefined
    };
    onSubmit(submitData);
  };

  return (
    <RoleGuard minimum="admin" fallback="page">
      <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
        <Card className="w-full max-w-md mx-4">
          <CardHeader>
            <CardTitle>
              {asset ? "Edit Network Asset" : "Add Network Asset"}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <Label htmlFor="name">Asset Name</Label>
                <Input
                  id="name"
                  value={formData.name}
                  onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                  placeholder="e.g., Web Server 01"
                  required
                />
              </div>

              <div>
                <Label htmlFor="ipAddress">IP Address</Label>
                <Input
                  id="ipAddress"
                  value={formData.ipAddress}
                  onChange={(e) => setFormData({ ...formData, ipAddress: e.target.value })}
                  placeholder="e.g., 192.168.1.100"
                  required
                />
              </div>

              <div>
                <Label htmlFor="assetType">Asset Type</Label>
                {/* A free-text input here could only ever produce a value the server
                    now rejects — the asset vocabulary is closed (NETWORK_ASSET_TYPES).
                    A select is the honest control: it offers exactly what will save. */}
                <Select
                  value={formData.assetType}
                  onValueChange={(value) => setFormData({ ...formData, assetType: value })}
                >
                  <SelectTrigger id="assetType" data-testid="select-asset-type">
                    <SelectValue placeholder="Select an asset type" />
                  </SelectTrigger>
                  <SelectContent>
                    {NETWORK_ASSET_TYPES.map((t) => (
                      <SelectItem key={t} value={t}>
                        {t.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div>
                <Label htmlFor="segmentId">Network Segment</Label>
                <Select 
                  value={formData.segmentId} 
                  onValueChange={(value) => setFormData({ ...formData, segmentId: value })}
                >
                  <SelectTrigger>
                    <SelectValue placeholder="Select segment" />
                  </SelectTrigger>
                  <SelectContent>
                    {segments.map(s => (
                      <SelectItem key={s.id} value={s.id}>{s.name} ({s.cidr})</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div>
                <Label htmlFor="status">Status</Label>
                <Select 
                  value={formData.status} 
                  onValueChange={(value) => setFormData({ ...formData, status: value as any })}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="active">Active</SelectItem>
                    <SelectItem value="inactive">Inactive</SelectItem>
                    <SelectItem value="maintenance">Maintenance</SelectItem>
                    <SelectItem value="decommissioned">Decommissioned</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div>
                <Label htmlFor="macAddress">MAC Address (Optional)</Label>
                <Input
                  id="macAddress"
                  value={formData.macAddress}
                  onChange={(e) => setFormData({ ...formData, macAddress: e.target.value })}
                  placeholder="e.g., AA:BB:CC:DD:EE:FF"
                />
              </div>

              <div>
                <Label htmlFor="operatingSystem">Operating System (Optional)</Label>
                <Input
                  id="operatingSystem"
                  value={formData.operatingSystem}
                  onChange={(e) => setFormData({ ...formData, operatingSystem: e.target.value })}
                  placeholder="e.g., Ubuntu 20.04"
                />
              </div>

              <div className="flex space-x-2 pt-4">
                <Button type="button" variant="outline" onClick={onClose} className="flex-1">
                  Cancel
                </Button>
                <Button type="submit" disabled={isSubmitting} className="flex-1">
                  {isSubmitting ? "Saving..." : asset ? "Update" : "Create"}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      </div>
    </RoleGuard>
  );
}