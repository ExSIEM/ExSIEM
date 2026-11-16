import { useState, useEffect, useMemo } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useRole } from "@/hooks/useRole";
import { useQuery, useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useForm, type Resolver } from "react-hook-form";
import { z } from "zod";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { importOutcome } from "@/lib/importOutcome";
import { apiJson, apiRequest } from "@/lib/queryClient";
import type { NetworkAsset, InsertNetworkAsset, NetworkSegment, InsertNetworkSegment } from "@shared/schema";
import { lazyZodResolver } from "@/lib/lazyZodResolver";
import { 
  Server, 
  Monitor, 
  Router, 
  Shield, 
  Database, 
  Smartphone, 
  Globe, 
  Plus, 
  Edit, 
  Trash2, 
  ArrowLeft,
  Network,
  HardDrive,
  Wifi,
  Settings,
  Upload,
  FileText,
  HelpCircle,
  Download,
  Info,
  Bug,
  ShieldAlert
} from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Link, useLocation } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { ObjectUploader } from "@/components/ObjectUploader";
import type { UploadResult } from "@uppy/core";

const ASSET_TYPE_ICONS = {
  server: Server,
  workstation: Monitor,
  router: Router,
  switch: Network,
  firewall: Shield,
  load_balancer: Globe,
  database: Database,
  application: HardDrive,
  iot_device: Wifi,
  mobile_device: Smartphone,
};

const ASSET_TYPE_LABELS = {
  server: "Server",
  workstation: "Workstation",
  router: "Router",
  switch: "Network Switch",
  firewall: "Firewall",
  load_balancer: "Load Balancer",
  database: "Database",
  application: "Application",
  iot_device: "IoT Device",
  mobile_device: "Mobile Device",
};

const CRITICALITY_COLORS = {
  critical: "destructive",
  high: "destructive",
  medium: "secondary",
  low: "secondary",
} as const;

const STATUS_COLORS = {
  active: "default",
  inactive: "secondary",
  maintenance: "secondary",
  decommissioned: "destructive",
} as const;

const ASSET_CSV_TEMPLATE = `name,assetType,ipAddress,macAddress,hostname,operatingSystem,criticality,status,location,department
Web Server 1,server,192.168.1.10,AA:BB:CC:DD:EE:01,web01.local,Ubuntu 22.04,high,active,Data Center,IT
Database Server,database,192.168.1.20,AA:BB:CC:DD:EE:02,db01.local,PostgreSQL 15,critical,active,Data Center,IT
Office Router,router,192.168.1.1,AA:BB:CC:DD:EE:03,router01.local,Cisco IOS,high,active,Office,Infrastructure`;

const SEGMENT_CSV_TEMPLATE = `name,networkRange,segmentType,securityZone,vlanId,description
Production Network,192.168.1.0/24,production,trusted,100,Main production servers
DMZ Network,10.0.1.0/24,dmz,untrusted,200,Public-facing services
Guest Network,10.0.2.0/24,guest,untrusted,300,Guest WiFi access`;

const downloadCSVTemplate = (type: 'assets' | 'segments') => {
  const content = type === 'assets' ? ASSET_CSV_TEMPLATE : SEGMENT_CSV_TEMPLATE;
  const filename = type === 'assets' ? 'assets_template.csv' : 'segments_template.csv';
  const blob = new Blob([content], { type: 'text/csv' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
};

// Both are loaded when a form first validates (lib/lazyZodResolver).
const loadCreateAssetSchema = () => import("@shared/schema").then(({ insertNetworkAssetSchema }) => insertNetworkAssetSchema.omit({
  tenantId: true,
  parentAssetId: true,
  metadata: true,
  lastSeen: true,
  discoveredAt: true,
}).extend({
  // NOTE: ipAddress is deliberately NOT overridden here. It used to be widened to
  // a bare `z.string().optional()`, which meant the form happily submitted
  // "not-an-ip" and the user saw a generic API error instead of a field error.
  // Inheriting the shared IPv4/IPv6/CIDR refinement puts the message on the input.
  hostname: z.string().optional(),
  macAddress: z.string().optional(),
  operatingSystem: z.string().optional(),
  version: z.string().optional(),
  location: z.string().optional(),
  department: z.string().optional(),
  owner: z.string().optional(),
  segmentId: z.string().optional(),
}));
type CreateAssetSchema = Awaited<ReturnType<typeof loadCreateAssetSchema>>;

const loadCreateSegmentSchema = () => import("@shared/schema").then(({ insertNetworkSegmentSchema }) => insertNetworkSegmentSchema.omit({
  tenantId: true,
  parentSegmentId: true,
}));

type CreateAssetForm = z.infer<CreateAssetSchema>;
// The shared schema normalises these four fields through z.preprocess, whose input
// type is `unknown`; what the form's controls hold is the string (or nothing).
type CreateAssetFormInput = Omit<z.input<CreateAssetSchema>, "assetType" | "criticality" | "status" | "ipAddress"> & {
  assetType: string;
  criticality?: string | null;
  status?: string | null;
  ipAddress?: string | null;
};
type CreateSegmentForm = z.infer<Awaited<ReturnType<typeof loadCreateSegmentSchema>>>;

export default function AssetsPage({ embedded = false }: { embedded?: boolean }) {
  const [, navigate] = useLocation();
  // POST /api/network-segments requires admin; the "Add Segment" button is
  // visible to all analysts on this page (the page itself is analyst-min)
  // so the button-level gate disables it for non-admins with an explanation.
  const { isAdmin } = useRole();
  const [assetDialogOpen, setAssetDialogOpen] = useState(false);
  const [segmentDialogOpen, setSegmentDialogOpen] = useState(false);
  const [editingAsset, setEditingAsset] = useState<NetworkAsset | null>(null);
  const [editingSegment, setEditingSegment] = useState<NetworkSegment | null>(null);
  const [selectedSegment, setSelectedSegment] = useState<string>("all");
  const [uploadType, setUploadType] = useState<'assets' | 'segments'>('assets');
  const { toast } = useToast();
  const queryClient = useQueryClient();

  // The search box and the segment filter go to the server. The page used to
  // receive the newest 1,000 assets and render every one of them, filtering by
  // segment in the browser: on a larger estate the rest were silently gone and
  // nothing could be found by name or IP. The term is debounced; the list
  // pages by offset and reads X-Total-Count.
  const [assetSearch, setAssetSearch] = useState("");
  const [assetTerm, setAssetTerm] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setAssetTerm(assetSearch.trim()), 300);
    return () => clearTimeout(t);
  }, [assetSearch]);
  const ASSET_PAGE = 50;
  const {
    data: assetPages, isLoading: assetsLoading, isError: assetsError,
    fetchNextPage: fetchMoreAssets, hasNextPage: hasMoreAssets, isFetchingNextPage: isFetchingMoreAssets,
  } = useInfiniteQuery<{ items: NetworkAsset[]; total: number }>({
    // Prefix-matches the ["/api/network-assets"] invalidations the mutations fire.
    queryKey: ["/api/network-assets", "paged", selectedSegment, assetTerm],
    queryFn: async ({ pageParam }) => {
      const params = new URLSearchParams({ limit: String(ASSET_PAGE), offset: String(pageParam) });
      if (selectedSegment !== "all") params.set("segmentId", selectedSegment);
      if (assetTerm) params.set("search", assetTerm);
      const r = await apiRequest(`/api/network-assets?${params}`, "GET");
      if (!r.ok) throw new Error(`Failed to fetch assets: ${r.status}`);
      const items = await r.json();
      const total = parseInt(r.headers.get("X-Total-Count") || "0", 10);
      return { items: Array.isArray(items) ? items : [], total: Number.isFinite(total) ? total : 0 };
    },
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((n, p) => n + p.items.length, 0);
      return last.items.length === ASSET_PAGE && loaded < last.total ? loaded : undefined;
    },
  });
  const assets = useMemo(() => assetPages?.pages.flatMap((p) => p.items) ?? [], [assetPages]);
  const assetsTotal = assetPages?.pages[0]?.total ?? assets.length;

  const { data: segments = [], isLoading: segmentsLoading, isError: segmentsError } = useQuery<NetworkSegment[]>({
    queryKey: ["/api/network-segments"],
  });

  const assetForm = useForm<CreateAssetFormInput, unknown, CreateAssetForm>({
    // The resolver is typed by the schema's `unknown` preprocess inputs, a superset
    // of the strings the form holds; the output type is the same either way.
    resolver: lazyZodResolver(loadCreateAssetSchema) as unknown as Resolver<CreateAssetFormInput, unknown, CreateAssetForm>,
    defaultValues: {
      name: "",
      assetType: "server",
      ipAddress: "",
      macAddress: "",
      hostname: "",
      operatingSystem: "",
      version: "",
      location: "",
      department: "",
      owner: "",
      criticality: "medium",
      status: "active",
    },
  });

  const segmentForm = useForm<CreateSegmentForm>({
    resolver: lazyZodResolver(loadCreateSegmentSchema),
    defaultValues: {
      name: "",
      description: "",
      networkRange: "",
      vlanId: 0,
      segmentType: "internal",
      securityZone: "trusted",
    },
  });

  const createAssetMutation = useMutation({
    mutationFn: async (data: CreateAssetForm) => {
      return apiJson<NetworkAsset>("/api/network-assets", "POST", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/network-assets"] });
      toast({
        title: "Success",
        description: "Network asset created successfully",
      });
      setAssetDialogOpen(false);
      assetForm.reset();
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const createSegmentMutation = useMutation({
    mutationFn: async (data: CreateSegmentForm) => {
      return apiJson<NetworkSegment>("/api/network-segments", "POST", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/network-segments"] });
      toast({
        title: "Success",
        description: "Network segment created successfully",
      });
      setSegmentDialogOpen(false);
      segmentForm.reset();
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const updateAssetMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: Partial<NetworkAsset> }) => {
      return apiJson<NetworkAsset>(`/api/network-assets/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/network-assets"] });
      // Close and reset like the create path does. Clearing editingAsset alone left the
      // dialog open in "Add Network Asset" mode with the edited values, so a second
      // submit created a duplicate asset.
      setEditingAsset(null);
      setAssetDialogOpen(false);
      assetForm.reset();
      toast({
        title: "Success",
        description: "Asset updated successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const deleteAssetMutation = useMutation({
    mutationFn: async (assetId: string) => {
      return apiJson(`/api/network-assets/${assetId}`, "DELETE");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/network-assets"] });
      toast({
        title: "Success",
        description: "Asset deleted successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const updateSegmentMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: Partial<NetworkSegment> }) => {
      return apiJson<NetworkSegment>(`/api/network-segments/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/network-segments"] });
      setEditingSegment(null);
      setSegmentDialogOpen(false);
      segmentForm.reset();
      toast({ title: "Success", description: "Segment updated successfully" });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const deleteSegmentMutation = useMutation({
    mutationFn: async (segmentId: string) => {
      return apiJson(`/api/network-segments/${segmentId}`, "DELETE");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/network-segments"] });
      toast({ title: "Success", description: "Segment deleted successfully" });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const discoverMutation = useMutation({
    mutationFn: () => apiJson("/api/network-assets/discover", "POST"),
    onSuccess: () => {
      toast({ title: "Discovery Triggered", description: "Scanning recent logs for new assets. Refresh in a moment." });
      setTimeout(() => queryClient.invalidateQueries({ queryKey: ["/api/network-assets"] }), 4000);
    },
    onError: (error: any) => {
      toast({ title: "Discovery Failed", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const vulnScanMutation = useMutation({
    mutationFn: (assetId: string) =>
      apiJson<{ message: string; findings: number }>(`/api/assets/${assetId}/vuln-scan`, "POST"),
    onSuccess: (data) => {
      toast({
        title: "Vulnerability Scan Complete",
        description: data?.message || `Scan finished with ${data?.findings ?? 0} findings.`,
      });
      // Query keys for vulnerabilities embed the filter query string, so
      // invalidate by prefix rather than exact key.
      queryClient.invalidateQueries({
        predicate: (q) => String(q.queryKey[0]).startsWith("/api/vulnerabilities"),
      });
    },
    onError: (error: any) => {
      toast({
        title: "Vulnerability Scan Failed",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  // Asset types that can run the ExSIEM agent and report software inventory.
  const isEndpointAsset = (asset: NetworkAsset) =>
    asset.assetType === "server" || asset.assetType === "workstation";

  // The server did the segment filtering and the searching; these are its rows.
  const filteredAssets = assets;

  const getAssetIcon = (assetType: string) => {
    const Icon = ASSET_TYPE_ICONS[assetType as keyof typeof ASSET_TYPE_ICONS] || HardDrive;
    return <Icon className="h-5 w-5" />;
  };

  const handleEditAsset = (asset: NetworkAsset) => {
    setEditingAsset(asset);
    assetForm.reset({
      name: asset.name,
      assetType: asset.assetType as CreateAssetForm["assetType"],
      ipAddress: asset.ipAddress || "",
      macAddress: asset.macAddress || "",
      hostname: asset.hostname || "",
      operatingSystem: asset.operatingSystem || "",
      version: asset.version || "",
      location: asset.location || "",
      department: asset.department || "",
      owner: asset.owner || "",
      criticality: asset.criticality as CreateAssetForm["criticality"],
      status: asset.status as CreateAssetForm["status"],
    });
    setAssetDialogOpen(true);
  };

  const onSubmitAsset = (data: CreateAssetForm) => {
    if (editingAsset) {
      updateAssetMutation.mutate({ id: editingAsset.id, data });
    } else {
      createAssetMutation.mutate(data);
    }
  };

  const handleEditSegment = (segment: NetworkSegment) => {
    setEditingSegment(segment);
    segmentForm.reset({
      name: segment.name,
      description: segment.description || "",
      networkRange: segment.networkRange || "",
      vlanId: segment.vlanId || 0,
      segmentType: segment.segmentType || "internal",
      securityZone: segment.securityZone || "trusted",
    });
    setSegmentDialogOpen(true);
  };

  const onSubmitSegment = (data: CreateSegmentForm) => {
    if (editingSegment) {
      updateSegmentMutation.mutate({ id: editingSegment.id, data });
    } else {
      createSegmentMutation.mutate(data);
    }
  };

  const handleGetUploadParameters = async () => {
    try {
      const data = await apiJson<{ uploadURL: string }>("/api/objects/upload", "POST");
      return {
        method: 'PUT' as const,
        url: data?.uploadURL || '',
      };
    } catch (error) {
      throw error;
    }
  };

  const handleUploadComplete = async (result: UploadResult<Record<string, unknown>, Record<string, unknown>>) => {
    if (result.successful && result.successful.length > 0) {
      const uploadedFile = result.successful[0];
      const csvUrl = uploadedFile.uploadURL;
      
      try {
        const data = await apiJson<{ message: string; results?: { success?: number; failed?: number; errors?: string[] } }>("/api/assets/bulk-import", "POST", {
          csvUrl,
          importType: uploadType
        });
        
        // Refresh the appropriate data
        if (uploadType === 'assets') {
          queryClient.invalidateQueries({ queryKey: ["/api/network-assets"] });
        } else {
          queryClient.invalidateQueries({ queryKey: ["/api/network-segments"] });
        }
        
        // The route answers 200 with per-row results: an import where every row
        // failed used to toast "Import Successful — Successfully imported 0
        // asset(s)". Say what happened to the rows.
        toast(importOutcome(uploadType, data?.results, data?.message));
      } catch (error: any) {
        toast({
          title: "Import Failed", 
          description: error?.message || 'Operation failed',
          variant: "destructive",
        });
      }
    }
  };

  if (assetsError || segmentsError) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <p className="text-red-500 text-lg">Failed to load assets. Please refresh the page.</p>
      </div>
    );
  }

  if (assetsLoading || segmentsLoading) {
    return (
      <div className="p-6">
      <div className="space-y-6">
        <div className="flex items-center justify-between">
          <div>
            {!embedded && (<h1 className="text-3xl font-bold">Asset Management</h1>)}
            <p className="text-muted-foreground">Network assets and inventory</p>
          </div>
        </div>
        <div className="grid gap-4">
          {[...Array(3)].map((_, i) => (
            <Card key={i} className="animate-pulse">
              <CardHeader className="h-24 bg-muted"></CardHeader>
            </Card>
          ))}
        </div>
      </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="p-6">
      <div className="space-y-6">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-4">
            {/* Goes where it says. It was window.history.back(): arriving from
                Log Management it went back to Log Management, and opened in a
                fresh tab it left the app. */}
            {!embedded && (<Button variant="ghost" size="sm" onClick={() => navigate("/dashboard")} data-testid="button-back-to-dashboard">
              <ArrowLeft className="h-4 w-4 mr-2" />
              Back to Dashboard
            </Button>)}
            <div>
              {!embedded && (<h1 className="text-3xl font-bold">Asset Management</h1>)}
              <p className="text-muted-foreground">Manage network assets, inventory, and topology</p>
            </div>
          </div>

          <div className="flex space-x-2 items-center">
            <Popover>
              <PopoverTrigger asChild>
                <Button variant="ghost" size="sm" className="text-gray-500 hover:text-gray-700 dark:text-gray-300" aria-label="Help">
                  <HelpCircle className="h-4 w-4" />
                </Button>
              </PopoverTrigger>
              <PopoverContent className="w-96" align="end">
                <div className="space-y-3">
                  <div className="flex items-center gap-2">
                    <Info className="h-4 w-4 text-blue-600" />
                    <h4 className="font-medium">CSV Import Format</h4>
                  </div>
                
                  {uploadType === 'assets' ? (
                    <div className="text-sm space-y-2">
                      <p className="text-gray-600">Required columns for assets:</p>
                      <div className="bg-muted p-2 rounded text-xs space-y-1">
                        <div><code className="font-semibold">name</code> - Asset name (required)</div>
                        <div><code className="font-semibold">assetType</code> - one of: server, workstation, router, switch, firewall, load_balancer, database, application, iot_device, mobile_device, domain_controller, endpoint, unknown</div>
                        <div><code>ipAddress</code> - IP address</div>
                        <div><code>macAddress</code> - MAC address</div>
                        <div><code>hostname</code> - Network hostname</div>
                        <div><code>operatingSystem</code> - OS name</div>
                        <div><code>criticality</code> - low, medium, high, critical</div>
                        <div><code>status</code> - active, inactive, maintenance</div>
                      </div>
                    </div>
                  ) : (
                    <div className="text-sm space-y-2">
                      <p className="text-gray-600">Required columns for segments:</p>
                      <div className="bg-muted p-2 rounded text-xs space-y-1">
                        <div><code className="font-semibold">name</code> - Segment name (required)</div>
                        <div><code className="font-semibold">networkRange</code> - CIDR notation (e.g., 192.168.1.0/24)</div>
                        <div><code>segmentType</code> - dmz, internal, guest, production, etc.</div>
                        <div><code>securityZone</code> - trusted, untrusted</div>
                        <div><code>vlanId</code> - VLAN identifier</div>
                        <div><code>description</code> - Description text</div>
                      </div>
                    </div>
                  )}
                
                  <Button 
                    variant="outline" 
                    size="sm" 
                    className="w-full"
                    onClick={() => downloadCSVTemplate(uploadType)}
                  >
                    <Download className="h-3 w-3 mr-2" />
                    Download {uploadType === 'assets' ? 'Assets' : 'Segments'} Template
                  </Button>
                </div>
              </PopoverContent>
            </Popover>

            <ObjectUploader
              maxNumberOfFiles={1}
              maxFileSize={10485760}
              onGetUploadParameters={handleGetUploadParameters}
              onComplete={handleUploadComplete}
              allowedFileTypes={["text/csv"]}
              buttonClassName="mr-2"
            >
              <Upload className="h-4 w-4 mr-2" />
              Import CSV
            </ObjectUploader>

            <Select value={uploadType} onValueChange={(value) => setUploadType(value as 'assets' | 'segments')}>
              <SelectTrigger className="w-32">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="assets">Assets</SelectItem>
                <SelectItem value="segments">Segments</SelectItem>
              </SelectContent>
            </Select>

            <Button
              variant="outline"
              onClick={() => discoverMutation.mutate()}
              disabled={discoverMutation.isPending}
            >
              <Wifi className="h-4 w-4 mr-2" />
              {discoverMutation.isPending ? "Scanning..." : "Auto-Discover"}
            </Button>

            <Dialog open={segmentDialogOpen} onOpenChange={(open) => {
              setSegmentDialogOpen(open);
              if (!open) { setEditingSegment(null); segmentForm.reset(); }
            }}>
              <DialogTrigger asChild>
                <Button
                  variant="outline"
                  disabled={!isAdmin}
                  title={!isAdmin ? "Adding a network segment requires admin role." : undefined}
                >
                  <Network className="h-4 w-4 mr-2" />
                  Add Segment{!isAdmin ? " (admin only)" : ""}
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>{editingSegment ? "Edit Network Segment" : "Create Network Segment"}</DialogTitle>
                  <DialogDescription>
                    {editingSegment ? "Update this network segment." : "Define a network segment to organize your assets."}
                  </DialogDescription>
                </DialogHeader>

                <Form {...segmentForm}>
                  <form onSubmit={segmentForm.handleSubmit(onSubmitSegment)} className="space-y-4">
                    <FormField
                      control={segmentForm.control}
                      name="name"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Segment Name</FormLabel>
                          <FormControl>
                            <Input placeholder="Production Network" {...field} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <FormField
                      control={segmentForm.control}
                      name="networkRange"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Network Range (CIDR)</FormLabel>
                          <FormControl>
                            <Input placeholder="192.168.1.0/24" {...field} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <div className="grid grid-cols-2 gap-4">
                      <FormField
                        control={segmentForm.control}
                        name="segmentType"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Segment Type</FormLabel>
                            <Select onValueChange={field.onChange} defaultValue={field.value}>
                              <FormControl>
                                <SelectTrigger>
                                  <SelectValue placeholder="Select type" />
                                </SelectTrigger>
                              </FormControl>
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
                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={segmentForm.control}
                        name="securityZone"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Security Zone</FormLabel>
                            <Select onValueChange={field.onChange} defaultValue={field.value ?? undefined}>
                              <FormControl>
                                <SelectTrigger>
                                  <SelectValue placeholder="Select zone" />
                                </SelectTrigger>
                              </FormControl>
                              <SelectContent>
                                <SelectItem value="trusted">Trusted</SelectItem>
                                <SelectItem value="untrusted">Untrusted</SelectItem>
                                <SelectItem value="restricted">Restricted</SelectItem>
                                <SelectItem value="public">Public</SelectItem>
                                <SelectItem value="guest">Guest</SelectItem>
                              </SelectContent>
                            </Select>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>

                    <FormField
                      control={segmentForm.control}
                      name="description"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Description</FormLabel>
                          <FormControl>
                            <Textarea
                              placeholder="Describe this network segment..."
                              className="resize-none"
                              {...field}
                              value={field.value ?? ''}
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <div className="flex justify-end space-x-2">
                      <Button
                        type="button"
                        variant="outline"
                        onClick={() => setSegmentDialogOpen(false)}
                      >
                        Cancel
                      </Button>
                      <Button type="submit" disabled={createSegmentMutation.isPending || updateSegmentMutation.isPending}>
                        {editingSegment ? "Update Segment" : "Create Segment"}
                      </Button>
                    </div>
                  </form>
                </Form>
              </DialogContent>
            </Dialog>

            <Dialog open={assetDialogOpen} onOpenChange={(open) => {
              setAssetDialogOpen(open);
              if (!open) { setEditingAsset(null); assetForm.reset(); }
            }}>
              <DialogTrigger asChild>
                <Button
                  disabled={!isAdmin}
                  title={!isAdmin ? "Adding a network asset requires admin role." : undefined}
                >
                  <Plus className="h-4 w-4 mr-2" />
                  Add Asset{!isAdmin ? " (admin only)" : ""}
                </Button>
              </DialogTrigger>
              <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
                <DialogHeader>
                  <DialogTitle>{editingAsset ? "Edit Asset" : "Add Network Asset"}</DialogTitle>
                  <DialogDescription>
                    Add a new network asset to your inventory management system.
                  </DialogDescription>
                </DialogHeader>

                <Form {...assetForm}>
                  <form onSubmit={assetForm.handleSubmit(onSubmitAsset)} className="space-y-4">
                    <div className="grid grid-cols-2 gap-4">
                      <FormField
                        control={assetForm.control}
                        name="name"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Asset Name</FormLabel>
                            <FormControl>
                              <Input placeholder="Web Server 01" {...field} />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={assetForm.control}
                        name="assetType"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Asset Type</FormLabel>
                            <Select onValueChange={field.onChange} defaultValue={field.value}>
                              <FormControl>
                                <SelectTrigger>
                                  <SelectValue placeholder="Select type" />
                                </SelectTrigger>
                              </FormControl>
                              <SelectContent>
                                {Object.entries(ASSET_TYPE_LABELS).map(([value, label]) => (
                                  <SelectItem key={value} value={value}>
                                    {label}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>

                    <div className="grid grid-cols-2 gap-4">
                      <FormField
                        control={assetForm.control}
                        name="ipAddress"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>IP Address</FormLabel>
                            <FormControl>
                              <Input placeholder="192.168.1.100 or 10.0.0.0/24" {...field} value={field.value ?? ""} />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={assetForm.control}
                        name="hostname"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Hostname</FormLabel>
                            <FormControl>
                              <Input placeholder="web-server-01" {...field} />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>

                    <div className="grid grid-cols-2 gap-4">
                      <FormField
                        control={assetForm.control}
                        name="operatingSystem"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Operating System</FormLabel>
                            <FormControl>
                              <Input placeholder="Ubuntu 22.04" {...field} />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={assetForm.control}
                        name="version"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Version</FormLabel>
                            <FormControl>
                              <Input placeholder="22.04.3 LTS" {...field} />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>

                    <div className="grid grid-cols-2 gap-4">
                      <FormField
                        control={assetForm.control}
                        name="location"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Location</FormLabel>
                            <FormControl>
                              <Input placeholder="Data Center A, Rack 12" {...field} />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={assetForm.control}
                        name="department"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Department</FormLabel>
                            <FormControl>
                              <Input placeholder="IT Infrastructure" {...field} />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>

                    <div className="grid grid-cols-3 gap-4">
                      <FormField
                        control={assetForm.control}
                        name="criticality"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Criticality</FormLabel>
                            <Select onValueChange={field.onChange} defaultValue={field.value ?? undefined}>
                              <FormControl>
                                <SelectTrigger>
                                  <SelectValue placeholder="Select criticality" />
                                </SelectTrigger>
                              </FormControl>
                              <SelectContent>
                                <SelectItem value="critical">Critical</SelectItem>
                                <SelectItem value="high">High</SelectItem>
                                <SelectItem value="medium">Medium</SelectItem>
                                <SelectItem value="low">Low</SelectItem>
                              </SelectContent>
                            </Select>
                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={assetForm.control}
                        name="status"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Status</FormLabel>
                            <Select onValueChange={field.onChange} defaultValue={field.value ?? undefined}>
                              <FormControl>
                                <SelectTrigger>
                                  <SelectValue placeholder="Select status" />
                                </SelectTrigger>
                              </FormControl>
                              <SelectContent>
                                <SelectItem value="active">Active</SelectItem>
                                <SelectItem value="inactive">Inactive</SelectItem>
                                <SelectItem value="maintenance">Maintenance</SelectItem>
                                <SelectItem value="decommissioned">Decommissioned</SelectItem>
                              </SelectContent>
                            </Select>
                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={assetForm.control}
                        name="owner"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Owner</FormLabel>
                            <FormControl>
                              <Input placeholder="john.doe@company.com" {...field} />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>

                    <div className="flex justify-end space-x-2">
                      <Button
                        type="button"
                        variant="outline"
                        onClick={() => {
                          setAssetDialogOpen(false);
                          setEditingAsset(null);
                          assetForm.reset();
                        }}
                      >
                        Cancel
                      </Button>
                      <Button 
                        type="submit" 
                        disabled={createAssetMutation.isPending || updateAssetMutation.isPending}
                      >
                        {editingAsset ? "Update Asset" : "Add Asset"}
                      </Button>
                    </div>
                  </form>
                </Form>
              </DialogContent>
            </Dialog>
          </div>
        </div>

        <div className="bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 rounded-lg p-4 mb-6">
          <div className="flex items-start space-x-3">
            <FileText className="h-5 w-5 text-blue-600 dark:text-blue-400 mt-0.5" />
            <div>
              <h3 className="font-medium text-blue-900 dark:text-blue-100">CSV Import Format</h3>
              <p className="text-sm text-blue-700 dark:text-blue-300 mt-1">
                For assets: Include columns like name, assetType, ipAddress, hostname, operatingSystem, criticality, status
              </p>
              <p className="text-sm text-blue-700 dark:text-blue-300">
                For segments: Include columns like name, networkRange, segmentType, securityZone, description
              </p>
            </div>
          </div>
        </div>

        <Tabs defaultValue="assets" className="space-y-4">
          <TabsList>
            <TabsTrigger value="assets">Network Assets</TabsTrigger>
            <TabsTrigger value="segments">Network Segments</TabsTrigger>
          </TabsList>

          <TabsContent value="assets" className="space-y-4">
            <div className="flex items-center space-x-4">
              <Select value={selectedSegment} onValueChange={setSelectedSegment}>
                <SelectTrigger className="w-[200px]">
                  <SelectValue placeholder="Filter by segment" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Segments</SelectItem>
                  {segments.map((segment) => (
                    <SelectItem key={segment.id} value={segment.id}>
                      {segment.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                placeholder="Search name, hostname, IP, MAC or owner…"
                value={assetSearch}
                onChange={(e) => setAssetSearch(e.target.value)}
                className="max-w-sm"
                data-testid="input-asset-search"
              />
              {assetsTotal > filteredAssets.length && (
                <span className="text-xs text-muted-foreground" data-testid="assets-shown-of-total">
                  Showing {filteredAssets.length} of {assetsTotal} assets
                </span>
              )}
            </div>

            <div className="grid gap-4">
              {filteredAssets.map((asset) => (
                <Card key={asset.id}>
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-3">
                        {getAssetIcon(asset.assetType)}
                        <div>
                          <CardTitle>{asset.name}</CardTitle>
                          <CardDescription>
                            {ASSET_TYPE_LABELS[asset.assetType as keyof typeof ASSET_TYPE_LABELS]}
                            {asset.ipAddress && ` • ${asset.ipAddress}`}
                            {asset.hostname && ` • ${asset.hostname}`}
                          </CardDescription>
                        </div>
                      </div>
                      <div className="flex items-center space-x-2">
                        {typeof (asset as any).riskScore === 'number' && (
                          <Badge
                            variant="outline"
                            title={`Risk score (0-100) from critical/high/medium events on this asset over the last 30 days, scaled by business criticality and internet exposure. Informational log volume does not count.`}
                            className={
                              (asset as any).riskCategory === 'critical' ? 'border-red-500 text-red-500' :
                              (asset as any).riskCategory === 'high'     ? 'border-orange-500 text-orange-500' :
                              (asset as any).riskCategory === 'medium'   ? 'border-yellow-500 text-yellow-600' :
                              (asset as any).riskCategory === 'low'      ? 'border-blue-500 text-blue-500' :
                                                                           'border-gray-500 text-gray-500 dark:text-gray-400'
                            }
                          >
                            Risk {(asset as any).riskScore}
                          </Badge>
                        )}
                        <Badge variant={CRITICALITY_COLORS[asset.criticality as keyof typeof CRITICALITY_COLORS]}>
                          {asset.criticality}
                        </Badge>
                        <Badge variant={STATUS_COLORS[asset.status as keyof typeof STATUS_COLORS]}>
                          {asset.status}
                        </Badge>
                        {isEndpointAsset(asset) && (
                          <>
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => vulnScanMutation.mutate(asset.id)}
                              disabled={vulnScanMutation.isPending && vulnScanMutation.variables === asset.id}
                              aria-label={`Scan ${asset.hostname || asset.name} for CVEs`}
                              title="Scan for CVEs (re-scan stored software inventory)"
                            >
                              <Bug className="h-4 w-4" />
                            </Button>
                            {asset.hostname && (
                              <Link href={`/vulnerabilities?hostname=${encodeURIComponent(asset.hostname)}`}>
                                <a>
                                  <Button
                                    variant="outline"
                                    size="sm"
                                    aria-label={`View vulnerabilities for ${asset.hostname}`}
                                    title="View vulnerabilities for this host"
                                  >
                                    <ShieldAlert className="h-4 w-4" />
                                  </Button>
                                </a>
                              </Link>
                            )}
                          </>
                        )}
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => handleEditAsset(asset)}
                          aria-label={`Edit ${asset.hostname || asset.ipAddress || 'asset'}`}
                          title="Edit asset"
                        >
                          <Edit className="h-4 w-4" />
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => {
                            if (confirm("Are you sure you want to delete this asset?")) {
                              deleteAssetMutation.mutate(asset.id);
                            }
                          }}
                          disabled={deleteAssetMutation.isPending && deleteAssetMutation.variables === asset.id}
                          aria-label={`Delete ${asset.hostname || asset.ipAddress || 'asset'}`}
                          title="Delete asset"
                        >
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <div className="grid grid-cols-3 gap-4 text-sm">
                      <div>
                        <p className="font-medium">Operating System</p>
                        <p className="text-muted-foreground">{asset.operatingSystem || "Unknown"}</p>
                      </div>
                      <div>
                        <p className="font-medium">Location</p>
                        <p className="text-muted-foreground">{asset.location || "Not specified"}</p>
                      </div>
                      <div>
                        <p className="font-medium">Department</p>
                        <p className="text-muted-foreground">{asset.department || "Not specified"}</p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}
              {hasMoreAssets && (
                <div className="flex justify-center pt-2">
                  <Button variant="outline" size="sm" onClick={() => void fetchMoreAssets()} disabled={isFetchingMoreAssets} data-testid="button-load-more-assets">
                    {isFetchingMoreAssets ? "Loading…" : `Load ${Math.min(ASSET_PAGE, assetsTotal - filteredAssets.length)} more (${assetsTotal - filteredAssets.length} on the server)`}
                  </Button>
                </div>
              )}

              {filteredAssets.length === 0 && !assetsLoading && (
                <Card>
                  <CardContent className="flex flex-col items-center justify-center py-16">
                    <HardDrive className="h-12 w-12 text-muted-foreground mb-4" />
                    <h3 className="text-lg font-semibold mb-2">No Assets Found</h3>
                    <p className="text-muted-foreground text-center mb-4">
                      {assetTerm
                        ? "No assets match that search."
                        : selectedSegment === "all"
                          ? "Start building your asset inventory by adding your first network asset."
                          : "No assets found in the selected segment."
                      }
                    </p>
                    <Button onClick={() => setAssetDialogOpen(true)}>
                      <Plus className="h-4 w-4 mr-2" />
                      Add First Asset
                    </Button>
                  </CardContent>
                </Card>
              )}
            </div>
          </TabsContent>

          <TabsContent value="segments" className="space-y-4">
            <div className="grid gap-4">
              {segments.map((segment) => (
                <Card key={segment.id}>
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <div>
                        <CardTitle className="flex items-center space-x-2">
                          <Network className="h-5 w-5" />
                          <span>{segment.name}</span>
                        </CardTitle>
                        <CardDescription>{segment.description}</CardDescription>
                      </div>
                      <div className="flex items-center space-x-2">
                        <Badge variant="outline">{segment.segmentType}</Badge>
                        <Badge variant="secondary">{segment.securityZone}</Badge>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => handleEditSegment(segment)}
                          aria-label={`Edit segment ${segment.name || ''}`.trim()}
                          title="Edit segment"
                        >
                          <Edit className="h-4 w-4" />
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => {
                            if (confirm("Delete this network segment?")) {
                              deleteSegmentMutation.mutate(segment.id);
                            }
                          }}
                          disabled={deleteSegmentMutation.isPending && deleteSegmentMutation.variables === segment.id}
                          aria-label={`Delete segment ${segment.name || ''}`.trim()}
                          title="Delete segment"
                        >
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <div className="grid grid-cols-2 gap-4 text-sm">
                      <div>
                        <p className="font-medium">Network Range</p>
                        <p className="text-muted-foreground">{segment.networkRange}</p>
                      </div>
                      <div>
                        <p className="font-medium">VLAN ID</p>
                        <p className="text-muted-foreground">{segment.vlanId || "Not specified"}</p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}

              {segments.length === 0 && (
                <Card>
                  <CardContent className="flex flex-col items-center justify-center py-16">
                    <Network className="h-12 w-12 text-muted-foreground mb-4" />
                    <h3 className="text-lg font-semibold mb-2">No Network Segments</h3>
                    <p className="text-muted-foreground text-center mb-4">
                      Create network segments to organize and manage your network topology.
                    </p>
                    <Button onClick={() => setSegmentDialogOpen(true)}>
                      <Plus className="h-4 w-4 mr-2" />
                      Create First Segment
                    </Button>
                  </CardContent>
                </Card>
              )}
            </div>
          </TabsContent>
        </Tabs>
      </div>
      </div>
    </RoleGuard>
  );
}