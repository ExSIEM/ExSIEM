import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter, DialogDescription } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { 
  Plus,
  Search,
  Database,
  Tag,
  Trash2,
  Edit,
  RefreshCw,
  Loader2,
  Filter,
  FileJson,
  Globe,
  Clock,
  User,
  Server,
  Shield,
  Network,
  Lock,
  FileText,
  Mail,
  AlertTriangle,
  Settings,
  Code,
  Eye,
  EyeOff,
  Copy,
  Check,
  Cpu,
  HardDrive,
  Cloud,
  Box,
  Boxes,
  FileKey,
  Fingerprint,
  MapPin,
  Smartphone,
  Bug,
  Radar,
  Sparkles
} from "lucide-react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { PageHeader } from "@/components/layout/PageHeader";
import { ExNormModelBrowser } from "@/components/ExNormModelBrowser";

interface DataField {
  id: string;
  tenantId: string | null;
  fieldName: string;
  displayName: string;
  description: string | null;
  category: string;
  dataType: string;
  format: string | null;
  schemaStandard: string;
  ecsFieldPath: string | null;
  cimFieldName: string | null;
  isBuiltIn: boolean;
  isEnabled: boolean;
  usageCount: number;
  lastSeenAt: string | null;
  detectedBy: string;
  detectedFromSource: string | null;
  sampleValues: any;
  validationPattern: string | null;
  createdAt: string;
  updatedAt: string;
}

const categoryIcons: Record<string, any> = {
  timestamp: Clock,
  network: Network,
  authentication: Lock,
  host: Server,
  user: User,
  process: Cpu,
  file: FileText,
  http: Globe,
  dns: Globe,
  email: Mail,
  threat: AlertTriangle,
  system: Settings,
  cloud: Cloud,
  container: Box,
  orchestrator: Boxes,
  registry: FileKey,
  tls: Fingerprint,
  geo: MapPin,
  device: Smartphone,
  vulnerability: Bug,
  database: Database,
  observer: Radar,
  ai: Sparkles,
  custom: Code
};

const categoryColors: Record<string, string> = {
  timestamp: "bg-purple-500/10 text-purple-500 border-purple-500/20",
  network: "bg-blue-500/10 text-blue-500 border-blue-500/20",
  authentication: "bg-green-500/10 text-green-500 border-green-500/20",
  host: "bg-orange-500/10 text-orange-500 border-orange-500/20",
  user: "bg-cyan-500/10 text-cyan-500 border-cyan-500/20",
  process: "bg-yellow-500/10 text-yellow-500 border-yellow-500/20",
  file: "bg-pink-500/10 text-pink-500 border-pink-500/20",
  http: "bg-indigo-500/10 text-indigo-500 border-indigo-500/20",
  dns: "bg-teal-500/10 text-teal-500 border-teal-500/20",
  email: "bg-red-500/10 text-red-500 border-red-500/20",
  threat: "bg-red-600/10 text-red-600 border-red-600/20",
  system: "bg-gray-500/10 text-gray-500 dark:text-gray-400 border-gray-500/20",
  cloud: "bg-sky-500/10 text-sky-500 border-sky-500/20",
  container: "bg-blue-600/10 text-blue-600 border-blue-600/20",
  orchestrator: "bg-indigo-600/10 text-indigo-600 border-indigo-600/20",
  registry: "bg-amber-500/10 text-amber-500 border-amber-500/20",
  tls: "bg-emerald-500/10 text-emerald-500 border-emerald-500/20",
  geo: "bg-lime-600/10 text-lime-600 border-lime-600/20",
  device: "bg-fuchsia-500/10 text-fuchsia-500 border-fuchsia-500/20",
  vulnerability: "bg-rose-500/10 text-rose-500 border-rose-500/20",
  database: "bg-cyan-600/10 text-cyan-600 border-cyan-600/20",
  observer: "bg-stone-500/10 text-stone-500 dark:text-stone-400 border-stone-500/20",
  ai: "bg-purple-600/10 text-purple-600 border-purple-600/20",
  custom: "bg-violet-500/10 text-violet-500 border-violet-500/20"
};

const dataTypeColors: Record<string, string> = {
  string: "bg-blue-100 text-blue-700 dark:bg-blue-900/30 dark:text-blue-300",
  integer: "bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300",
  float: "bg-teal-100 text-teal-700 dark:bg-teal-900/30 dark:text-teal-300",
  boolean: "bg-purple-100 text-purple-700 dark:bg-purple-900/30 dark:text-purple-300",
  array: "bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-300",
  object: "bg-pink-100 text-pink-700 dark:bg-pink-900/30 dark:text-pink-300",
  ip: "bg-cyan-100 text-cyan-700 dark:bg-cyan-900/30 dark:text-cyan-300",
  datetime: "bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-300",
  duration: "bg-indigo-100 text-indigo-700 dark:bg-indigo-900/30 dark:text-indigo-300"
};

const CATEGORIES = [
  { value: "timestamp", label: "Timestamp" },
  { value: "network", label: "Network" },
  { value: "authentication", label: "Authentication" },
  { value: "host", label: "Host/Device" },
  { value: "user", label: "User" },
  { value: "process", label: "Process" },
  { value: "file", label: "File" },
  { value: "http", label: "HTTP/Web" },
  { value: "dns", label: "DNS" },
  { value: "email", label: "Email" },
  { value: "threat", label: "Threat Intelligence" },
  { value: "system", label: "System" },
  { value: "cloud", label: "Cloud" },
  { value: "container", label: "Container" },
  { value: "orchestrator", label: "Orchestrator" },
  { value: "registry", label: "Windows Registry" },
  { value: "tls", label: "TLS/Certificates" },
  { value: "geo", label: "Geolocation" },
  { value: "device", label: "Device" },
  { value: "vulnerability", label: "Vulnerability" },
  { value: "database", label: "Database" },
  { value: "observer", label: "Network Observer" },
  { value: "ai", label: "AI/LLM" },
  { value: "custom", label: "Custom" }
];

const DATA_TYPES = [
  { value: "string", label: "String" },
  { value: "integer", label: "Integer" },
  { value: "float", label: "Float" },
  { value: "boolean", label: "Boolean" },
  { value: "array", label: "Array" },
  { value: "object", label: "Object" },
  { value: "ip", label: "IP Address" },
  { value: "datetime", label: "Date/Time" },
  { value: "duration", label: "Duration" }
];

const SCHEMA_STANDARDS = [
  { value: "ecs", label: "ECS (Elastic)" },
  { value: "cim", label: "CIM (Splunk)" },
  { value: "cef", label: "CEF (ArcSight)" },
  { value: "leef", label: "LEEF (QRadar)" },
  { value: "custom", label: "Custom" }
];

export default function DataFields() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState<string>("all");
  const [selectedDataType, setSelectedDataType] = useState<string>("all");
  const [isCreateDialogOpen, setIsCreateDialogOpen] = useState(false);
  const [editingField, setEditingField] = useState<DataField | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  
  const [formData, setFormData] = useState({
    fieldName: "",
    displayName: "",
    description: "",
    category: "custom",
    dataType: "string",
    format: "",
    schemaStandard: "custom",
    ecsFieldPath: "",
    cimFieldName: "",
    isEnabled: true,
    validationPattern: "",
    sampleValues: ""
  });

  const { data: fields = [], isLoading, isError: fieldsError, refetch } = useQuery<DataField[]>({
    queryKey: ["/api/siem/data-fields"]
  });

  // Counted server-side — the field list caps at 2000, so these tiles topped
  // out there and the built-in / AI-detected split described only that page.
  const { data: fieldStats } = useQuery<{ total: number; builtIn: number; aiDetected: number; catalogTotal?: number }>({
    queryKey: ["/api/siem/data-fields/stats"],
  });

  const createMutation = useMutation({
    mutationFn: async (data: any) => {
      return apiJson("/api/siem/data-fields", "POST", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/data-fields"] });
      // A distinct query key (["/api/siem/data-fields/stats"]) feeds the
      // Total/Built-in/AI-detected tiles — the /data-fields invalidation
      // above does not cover it (TanStack Query matches by key-array
      // equality, not URL prefix), so each mutation that changes the field
      // set needs its own call.
      void queryClient.invalidateQueries({ queryKey: ["/api/siem/data-fields/stats"] });
      toast({ title: "Success", description: "Data field created successfully" });
      setIsCreateDialogOpen(false);
      resetForm();
    },
    onError: (error: any) => {
      toast({ 
        title: "Error", 
        description: error.message || "Failed to create data field",
        variant: "destructive" 
      });
    }
  });

  const updateMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: any }) => {
      return apiJson(`/api/siem/data-fields/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/data-fields"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/siem/data-fields/stats"] });
      toast({ title: "Success", description: "Data field updated successfully" });
      setEditingField(null);
      resetForm();
    },
    onError: (error: any) => {
      toast({ 
        title: "Error", 
        description: error.message || "Failed to update data field",
        variant: "destructive" 
      });
    }
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/siem/data-fields/${id}`, "DELETE");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/data-fields"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/siem/data-fields/stats"] });
      toast({ title: "Success", description: "Data field deleted successfully" });
    },
    onError: (error: any) => {
      toast({ 
        title: "Error", 
        description: error.message || "Failed to delete data field",
        variant: "destructive" 
      });
    }
  });

  const seedMutation = useMutation({
    mutationFn: async () => {
      return apiJson("/api/siem/data-fields/seed", "POST", {});
    },
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/data-fields"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/siem/data-fields/stats"] });
      toast({
        title: "Success",
        description: data.message || `Seeded ${data.count} data fields`
      });
    },
    onError: (error: any) => {
      toast({ 
        title: "Error", 
        description: error.message || "Failed to seed data fields",
        variant: "destructive" 
      });
    }
  });

  const discoverMutation = useMutation({
    mutationFn: async () => {
      return apiJson("/api/siem/data-fields/discover", "POST", {});
    },
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/data-fields"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/siem/data-fields/stats"] });
      toast({
        title: "Discovery complete",
        description: data.message || `Discovered ${data.discovered} fields`
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to discover data fields",
        variant: "destructive"
      });
    }
  });

  const resetForm = () => {
    setFormData({
      fieldName: "",
      displayName: "",
      description: "",
      category: "custom",
      dataType: "string",
      format: "",
      schemaStandard: "custom",
      ecsFieldPath: "",
      cimFieldName: "",
      isEnabled: true,
      validationPattern: "",
      sampleValues: ""
    });
  };

  const handleSubmit = () => {
    const data = {
      ...formData,
      sampleValues: formData.sampleValues ? 
        formData.sampleValues.split(",").map(v => v.trim()).filter(v => v) : 
        undefined
    };
    
    if (editingField) {
      updateMutation.mutate({ id: editingField.id, data });
    } else {
      createMutation.mutate(data);
    }
  };

  const openEditDialog = (field: DataField) => {
    setEditingField(field);
    setFormData({
      fieldName: field.fieldName,
      displayName: field.displayName,
      description: field.description || "",
      category: field.category,
      dataType: field.dataType,
      format: field.format || "",
      schemaStandard: field.schemaStandard || "custom",
      ecsFieldPath: field.ecsFieldPath || "",
      cimFieldName: field.cimFieldName || "",
      isEnabled: field.isEnabled,
      validationPattern: field.validationPattern || "",
      sampleValues: Array.isArray(field.sampleValues) ? field.sampleValues.join(", ") : ""
    });
  };

  const copyFieldName = async (fieldName: string) => {
    // Only claim "copied" when the clipboard write actually succeeded.
    if (!(await copyText(fieldName))) {
      toast({ title: "Copy failed", description: "Could not access the clipboard.", variant: "destructive" });
      return;
    }
    setCopiedField(fieldName);
    setTimeout(() => setCopiedField(null), 2000);
  };

  const allFilteredFields = fields.filter(field => {
    const matchesSearch = field.fieldName.toLowerCase().includes(searchQuery.toLowerCase()) ||
                         field.displayName.toLowerCase().includes(searchQuery.toLowerCase()) ||
                         (field.description?.toLowerCase().includes(searchQuery.toLowerCase()));
    const matchesCategory = selectedCategory === "all" || field.category === selectedCategory;
    const matchesDataType = selectedDataType === "all" || field.dataType === selectedDataType;
    return matchesSearch && matchesCategory && matchesDataType;
  });

  // Cap what we render to the DOM. The /api/siem/data-fields endpoint returns up to
  // 2,000 rows and each field renders as a heavy Radix row (a controlled Switch, three
  // Buttons, several Badges) — mounting the full set in one synchronous commit is
  // ~50k DOM nodes and blocked the main thread for seconds on open. Render the first N
  // (search/category/type filters narrow the set to see the rest); same pattern as the
  // ioc-management list cap.
  const MAX_RENDERED_FIELDS = 250;
  const filteredFields = allFilteredFields.slice(0, MAX_RENDERED_FIELDS);
  const fieldsTruncated = allFilteredFields.length > filteredFields.length;

  // KPI over the COMPLETE catalog, not the rendered subset. groupedFields below
  // is built from filteredFields, which is search/category/type-filtered AND
  // capped at MAX_RENDERED_FIELDS — deriving the Categories stat from it made
  // the card report the categories that happened to fit in the first 250 rows
  // (8, on a freshly seeded 1,065-field / 23-category tenant) instead of the
  // tenant's real category count (v86 audit finding V86-002).
  const totalCategories = new Set(fields.map(f => f.category)).size;
  // How much of the shipped catalog this install actually holds. The button used
  // to read "Update Standard Fields" the moment ONE built-in row existed, so an
  // install sitting at 82 of 1,065 looked complete and stayed that way for
  // months. Say the number instead.
  const catalogTotal = fieldStats?.catalogTotal ?? 0;
  const installedBuiltIn = fieldStats?.builtIn ?? 0;
  const missingBuiltIn = catalogTotal > 0 ? Math.max(0, catalogTotal - installedBuiltIn) : 0;

  const groupedFields = filteredFields.reduce((acc, field) => {
    if (!acc[field.category]) {
      acc[field.category] = [];
    }
    acc[field.category].push(field);
    return acc;
  }, {} as Record<string, DataField[]>);

  const CategoryIcon = ({ category }: { category: string }) => {
    const Icon = categoryIcons[category] || Database;
    return <Icon className="h-4 w-4" />;
  };

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="bg-background">
      <SIEMNavigation title="Data Fields" />
      
      <PageContainer>
        <PageHeader
          title="Data Fields"
          description="Manage log field definitions for correlation rules and event analysis"
          icon={Database}
          actions={<>
            <Button
              variant="outline"
              onClick={() => refetch()}
              disabled={isLoading}
              
              data-testid="btn-refresh-fields"
            >
              <RefreshCw className={`h-4 w-4 mr-2 ${isLoading ? 'animate-spin' : ''}`} />
              Refresh
            </Button>
            {/* Always visible: the seed endpoint is idempotent and additive, so
                an install seeded under an older, smaller catalog can pick up
                newly shipped built-in fields with the same button. */}
            <Button
              variant="outline"
              onClick={() => seedMutation.mutate()}
              disabled={seedMutation.isPending}
              className="border-green-700 text-green-400 hover:bg-green-900/20"
              data-testid="btn-seed-fields"
            >
              {seedMutation.isPending ? (
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              ) : (
                <HardDrive className="h-4 w-4 mr-2" />
              )}
              {missingBuiltIn > 0
                ? `Install ${missingBuiltIn} Missing Standard Field${missingBuiltIn === 1 ? "" : "s"}`
                : fields.some(f => f.isBuiltIn) ? "Update Standard Fields" : "Seed Standard Fields"}
            </Button>
            {/* Source-aware discovery: samples recent logs and registers
                normalized-payload paths the catalog doesn't cover. */}
            <Button
              variant="outline"
              onClick={() => discoverMutation.mutate()}
              disabled={discoverMutation.isPending}
              className="border-orange-700 text-orange-400 hover:bg-orange-900/20"
              data-testid="btn-discover-fields"
            >
              {discoverMutation.isPending ? (
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              ) : (
                <Search className="h-4 w-4 mr-2" />
              )}
              Discover From Logs
            </Button>
            <Button 
              onClick={() => setIsCreateDialogOpen(true)}
              className="bg-blue-600 hover:bg-blue-700"
              data-testid="btn-create-field"
            >
              <Plus className="h-4 w-4 mr-2" />
              Add Field
            </Button>
          </>}
        />

        {/* Two views of the vocabulary. The catalog is the installed field
            dictionary (rows in data_fields); ExNorm is the shipped model that
            says which spellings mean which field — the thing search and the
            rule engine actually resolve against (shared/exnorm.ts). */}
        <Tabs defaultValue="catalog" className="w-full">
          <TabsList className="mb-6">
            <TabsTrigger value="catalog" data-testid="tab-field-catalog">Field Catalog</TabsTrigger>
            <TabsTrigger value="exnorm" data-testid="tab-exnorm-model">ExNorm Model</TabsTrigger>
          </TabsList>
          <TabsContent value="exnorm">
            <ExNormModelBrowser />
          </TabsContent>
          <TabsContent value="catalog">

        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
          <Card className="bg-card border-border">
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-muted-foreground text-sm">Total Fields</p>
                  <p className="text-2xl font-bold text-foreground">{fieldStats?.total ?? "—"}</p>
                </div>
                <Database className="h-8 w-8 text-blue-400" />
              </div>
            </CardContent>
          </Card>
          <Card className="bg-card border-border">
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-muted-foreground text-sm">Categories</p>
                  <p className="text-2xl font-bold text-foreground">{totalCategories}</p>
                </div>
                <Tag className="h-8 w-8 text-green-400" />
              </div>
            </CardContent>
          </Card>
          <Card className="bg-card border-border">
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-muted-foreground text-sm">Built-in Fields</p>
                  <p className="text-2xl font-bold text-foreground">
                    {fieldStats?.builtIn ?? "—"}
                    {catalogTotal > 0 && (
                      <span className="text-base font-normal text-muted-foreground"> / {catalogTotal}</span>
                    )}
                  </p>
                  {missingBuiltIn > 0 && (
                    <p className="text-xs text-amber-400" data-testid="text-catalog-shortfall">
                      {missingBuiltIn} shipped field{missingBuiltIn === 1 ? "" : "s"} not installed
                    </p>
                  )}
                </div>
                <Shield className="h-8 w-8 text-purple-400" />
              </div>
            </CardContent>
          </Card>
          <Card className="bg-card border-border">
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-muted-foreground text-sm">Auto-Detected</p>
                  <p className="text-2xl font-bold text-foreground">
                    {fieldStats?.aiDetected ?? "—"}
                  </p>
                </div>
                <Cpu className="h-8 w-8 text-orange-400" />
              </div>
            </CardContent>
          </Card>
        </div>

        <Card className="bg-card border-border mb-6">
          <CardContent className="p-4">
            <div className="flex flex-wrap gap-4">
              <div className="flex-1 min-w-[200px]">
                <div className="relative">
                  <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search fields..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-10"
                    data-testid="input-search-fields"
                  />
                </div>
              </div>
              <Select value={selectedCategory} onValueChange={setSelectedCategory}>
                <SelectTrigger className="w-[180px]">
                  <Filter className="h-4 w-4 mr-2" />
                  <SelectValue placeholder="Category" />
                </SelectTrigger>
                <SelectContent >
                  <SelectItem value="all">All Categories</SelectItem>
                  {CATEGORIES.map(cat => (
                    <SelectItem key={cat.value} value={cat.value}>{cat.label}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={selectedDataType} onValueChange={setSelectedDataType}>
                <SelectTrigger className="w-[150px]">
                  <SelectValue placeholder="Data Type" />
                </SelectTrigger>
                <SelectContent >
                  <SelectItem value="all">All Types</SelectItem>
                  {DATA_TYPES.map(dt => (
                    <SelectItem key={dt.value} value={dt.value}>{dt.label}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </CardContent>
        </Card>

        {fieldsError ? (
          <div className="flex items-center justify-center py-12 text-red-500">
            <AlertTriangle className="h-8 w-8 mr-2" />
            Failed to load data fields.
          </div>
        ) : isLoading ? (
          <div className="flex items-center justify-center py-12">
            <Loader2 className="h-8 w-8 animate-spin text-blue-400" />
          </div>
        ) : filteredFields.length === 0 ? (
          <Card className="bg-card border-border">
            <CardContent className="p-12 text-center">
              <Database className="h-12 w-12 text-muted-foreground/60 mx-auto mb-4" />
              <h3 className="text-lg font-medium text-foreground mb-2">No Data Fields Found</h3>
              <p className="text-muted-foreground mb-4">
                {searchQuery || selectedCategory !== "all" || selectedDataType !== "all"
                  ? "Try adjusting your filters or search query"
                  : "Get started by adding your first data field"
                }
              </p>
              <Button 
                onClick={() => setIsCreateDialogOpen(true)}
                className="bg-blue-600 hover:bg-blue-700"
              >
                <Plus className="h-4 w-4 mr-2" />
                Add Field
              </Button>
            </CardContent>
          </Card>
        ) : (
          <div className="space-y-6">
            {fieldsTruncated && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-700 dark:text-amber-400">
                Showing the first {filteredFields.length} of {allFilteredFields.length} fields. Use search or the category / type filters to narrow the list.
              </div>
            )}
            {Object.entries(groupedFields).sort(([a], [b]) => a.localeCompare(b)).map(([category, categoryFields]) => (
              <Card key={category} className="bg-card border-border">
                <CardHeader className="pb-3">
                  <CardTitle className="flex items-center gap-2 text-foreground">
                    <span className={`p-2 rounded-lg border ${categoryColors[category] || categoryColors.custom}`}>
                      <CategoryIcon category={category} />
                    </span>
                    {CATEGORIES.find(c => c.value === category)?.label || category}
                    <Badge variant="secondary" className="ml-2">{categoryFields.length}</Badge>
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid gap-3">
                    {categoryFields.map((field) => (
                      <div 
                        key={field.id} 
                        className="flex items-center justify-between p-4 rounded-lg bg-muted/40 border border-border hover:border-primary/40 transition-colors"
                        data-testid={`field-row-${field.id}`}
                      >
                        <div className="flex-1">
                          <div className="flex items-center gap-3 mb-1">
                            <code className="text-primary font-mono text-sm bg-muted px-2 py-1 rounded">
                              {field.fieldName}
                            </code>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="h-6 w-6 p-0 text-muted-foreground hover:text-foreground"
                              onClick={() => copyFieldName(field.fieldName)}
                            >
                              {copiedField === field.fieldName ? (
                                <Check className="h-3 w-3 text-green-400" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </Button>
                            <span className="text-foreground/80">{field.displayName}</span>
                            {field.isBuiltIn && (
                              <Badge variant="outline" className="text-xs border-purple-500/30 text-purple-400">
                                Built-in
                              </Badge>
                            )}
                            {field.detectedBy === 'ai' && (
                              <Badge variant="outline" className="text-xs border-orange-500/30 text-orange-400">
                                AI Detected
                              </Badge>
                            )}
                            {field.detectedBy === 'discovered' && (
                              <Badge variant="outline" className="text-xs border-amber-500/30 text-amber-400">
                                Discovered
                              </Badge>
                            )}
                          </div>
                          <p className="text-sm text-muted-foreground">{field.description}</p>
                          <div className="flex items-center gap-2 mt-2">
                            <Badge className={`text-xs ${dataTypeColors[field.dataType] || 'bg-muted text-foreground/80'}`}>
                              {field.dataType}
                            </Badge>
                            {field.schemaStandard !== 'custom' && (
                              <Badge variant="outline" className="text-xs border-border text-muted-foreground">
                                {(field.schemaStandard || 'custom').toUpperCase()}
                              </Badge>
                            )}
                            {field.format && (
                              <span className="text-xs text-muted-foreground">Format: {field.format}</span>
                            )}
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <Switch
                            checked={field.isEnabled}
                            onCheckedChange={(checked) => updateMutation.mutate({ 
                              id: field.id, 
                              data: { isEnabled: checked } 
                            })}
                            disabled={field.isBuiltIn}
                          />
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => openEditDialog(field)}
                            disabled={field.isBuiltIn}
                            className="text-muted-foreground hover:text-foreground"
                            aria-label={`Edit field ${field.id}`}
                            data-testid={`btn-edit-field-${field.id}`}
                          >
                            <Edit className="h-4 w-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => { if (confirm(`Delete data field "${field.displayName ?? field.fieldName}"? This cannot be undone.`)) deleteMutation.mutate(field.id); }}
                            disabled={field.isBuiltIn}
                            className="text-muted-foreground hover:text-destructive"
                            aria-label={`Delete field ${field.id}`}
                            data-testid={`btn-delete-field-${field.id}`}
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        )}
          </TabsContent>
        </Tabs>
      </PageContainer>

      <Dialog open={isCreateDialogOpen || !!editingField} onOpenChange={(open) => {
        if (!open) {
          setIsCreateDialogOpen(false);
          setEditingField(null);
          resetForm();
        }
      }}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Database className="h-5 w-5 text-blue-400" />
              {editingField ? "Edit Data Field" : "Add New Data Field"}
            </DialogTitle>
            <DialogDescription className="text-muted-foreground">
              Define a new log field for use in correlation rules and event filtering
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-4">
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="fieldName">Field Name *</Label>
                <Input
                  id="fieldName"
                  value={formData.fieldName}
                  onChange={(e) => setFormData({ ...formData, fieldName: e.target.value })}
                  placeholder="e.g., source.ip or user.name"
                  className="font-mono"
                  data-testid="input-field-name"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="displayName">Display Name *</Label>
                <Input
                  id="displayName"
                  value={formData.displayName}
                  onChange={(e) => setFormData({ ...formData, displayName: e.target.value })}
                  placeholder="e.g., Source IP Address"
                  
                  data-testid="input-display-name"
                />
              </div>
            </div>

            <div className="space-y-2">
              <Label htmlFor="description">Description</Label>
              <Textarea
                id="description"
                value={formData.description}
                onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                placeholder="Describe what this field represents..."
                
                rows={2}
                data-testid="input-description"
              />
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label>Category *</Label>
                <Select 
                  value={formData.category} 
                  onValueChange={(v) => setFormData({ ...formData, category: v })}
                >
                  <SelectTrigger >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent >
                    {CATEGORIES.map(cat => (
                      <SelectItem key={cat.value} value={cat.value}>{cat.label}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label>Data Type *</Label>
                <Select 
                  value={formData.dataType} 
                  onValueChange={(v) => setFormData({ ...formData, dataType: v })}
                >
                  <SelectTrigger >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent >
                    {DATA_TYPES.map(dt => (
                      <SelectItem key={dt.value} value={dt.value}>{dt.label}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label>Schema Standard</Label>
                <Select 
                  value={formData.schemaStandard} 
                  onValueChange={(v) => setFormData({ ...formData, schemaStandard: v })}
                >
                  <SelectTrigger >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent >
                    {SCHEMA_STANDARDS.map(ss => (
                      <SelectItem key={ss.value} value={ss.value}>{ss.label}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="format">Format</Label>
                <Input
                  id="format"
                  value={formData.format}
                  onChange={(e) => setFormData({ ...formData, format: e.target.value })}
                  placeholder="e.g., ipv4, email, uuid"
                  
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="ecsFieldPath">ECS Field Path</Label>
                <Input
                  id="ecsFieldPath"
                  value={formData.ecsFieldPath}
                  onChange={(e) => setFormData({ ...formData, ecsFieldPath: e.target.value })}
                  placeholder="e.g., source.ip"
                  className="font-mono text-sm"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="cimFieldName">CIM Field Name</Label>
                <Input
                  id="cimFieldName"
                  value={formData.cimFieldName}
                  onChange={(e) => setFormData({ ...formData, cimFieldName: e.target.value })}
                  placeholder="e.g., src_ip"
                  className="font-mono text-sm"
                />
              </div>
            </div>

            <div className="space-y-2">
              <Label htmlFor="sampleValues">Sample Values (comma-separated)</Label>
              <Input
                id="sampleValues"
                value={formData.sampleValues}
                onChange={(e) => setFormData({ ...formData, sampleValues: e.target.value })}
                placeholder="e.g., 192.168.1.1, 10.0.0.1, 172.16.0.1"
                
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="validationPattern">Validation Pattern (Regex)</Label>
              <Input
                id="validationPattern"
                value={formData.validationPattern}
                onChange={(e) => setFormData({ ...formData, validationPattern: e.target.value })}
                placeholder="e.g., ^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$"
                className="font-mono text-sm"
              />
            </div>

            <div className="flex items-center gap-2">
              <Switch
                id="isEnabled"
                checked={formData.isEnabled}
                onCheckedChange={(checked) => setFormData({ ...formData, isEnabled: checked })}
              />
              <Label htmlFor="isEnabled">Field is enabled</Label>
            </div>
          </div>

          <DialogFooter>
            <Button 
              variant="outline" 
              onClick={() => {
                setIsCreateDialogOpen(false);
                setEditingField(null);
                resetForm();
              }}
              
            >
              Cancel
            </Button>
            <Button 
              onClick={handleSubmit}
              disabled={!formData.fieldName || !formData.displayName || createMutation.isPending || updateMutation.isPending}
              className="bg-blue-600 hover:bg-blue-700"
              data-testid="btn-submit-field"
            >
              {(createMutation.isPending || updateMutation.isPending) && (
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              )}
              {editingField ? "Update Field" : "Create Field"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
    </RoleGuard>
  );
}
