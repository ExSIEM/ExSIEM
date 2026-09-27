import { useState, useEffect, useMemo } from "react";
import { copyText } from "@/lib/copyText";
import { RoleGuard, ContentDevOnly } from "@/components/RoleGuard";
import { useAuth } from "@/hooks/useAuth";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { mispOutcome } from "@/lib/mispOutcome";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { isUnauthorizedError } from "@/lib/authUtils";
import {
  Target,
  Database,
  Network,
  ExternalLink,
  Hash,
  Mail,
  Settings,
  Search,
  Plus,
  Edit,
  Trash2,
  Copy,
  Download,
  Upload,
  Eye,
  EyeOff,
  ArrowLeft,
  Globe,
  Shield,
  AlertTriangle,
  CheckCircle,
  Clock,
  Filter,
  FileText,
  AlertCircle,
  Circle
} from "lucide-react";
import { Link } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";

// DOM cap for the MISP attribute browser (see MispEventBrowser).
const MAX_RENDERED_ATTRIBUTES = 200;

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
  mispEventId?: string;
  tlp: 'white' | 'green' | 'amber' | 'red';
  detectionCount: number;
  falsePositiveCount: number;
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
  owner: string;
  subscriberCount: number;
  tags: string[];
}

export default function IOCManagement() {
  const { user } = useAuth();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState("iocs");
  const [searchQuery, setSearchQuery] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("all");
  const [threatLevelFilter, setThreatLevelFilter] = useState("all");
  const [showAddIOC, setShowAddIOC] = useState(false);
  const [showAddRefSet, setShowAddRefSet] = useState(false);
  const [showAddMisp, setShowAddMisp] = useState(false);
  const [showImportModal, setShowImportModal] = useState(false);
  const [showMispBrowser, setShowMispBrowser] = useState(false);
  const [selectedMispConfig, setSelectedMispConfig] = useState<any>(null);
  const [selectedMispEvent, setSelectedMispEvent] = useState<any>(null);
  const [selectedAttributes, setSelectedAttributes] = useState<string[]>([]);
  const [editingIOC, setEditingIOC] = useState<IOCEntry | null>(null);
  const [editingRefSet, setEditingRefSet] = useState<RefSet | null>(null);
  const [newIOC, setNewIOC] = useState<Partial<IOCEntry>>({
    type: "IP",
    confidence: 80,
    threatLevel: "medium",
    isActive: true,
    tlp: "white",
    tags: []
  });

  const [newRefSet, setNewRefSet] = useState<Partial<RefSet>>({
    category: "General",
    isPublic: false,
    tags: []
  });

  // The dialogs close, reset and report ONLY when the server has answered. They
  // used to do all three right after .mutate(), so a 400/409 showed "IOC Added"
  // and then "Failed to create IOC", with the typed values already gone.
  const resetIocDialog = () => {
    setNewIOC({ type: "IP", confidence: 80, threatLevel: "medium", isActive: true, tlp: "white", tags: [] });
    setEditingIOC(null);
    setShowAddIOC(false);
  };
  const resetRefSetDialog = () => {
    setNewRefSet({ category: "General", isPublic: false, tags: [] });
    setEditingRefSet(null);
    setShowAddRefSet(false);
  };
  const [viewingRefSet, setViewingRefSet] = useState<RefSet | null>(null);
  const [showViewRefSet, setShowViewRefSet] = useState(false);

  // NOTE: no per-page auth redirect here. App.tsx already gates every route on
  // authentication (shows a loading spinner while `/api/auth/user` resolves, then
  // the login page if unauthenticated), so this page only ever mounts once `user`
  // is known. The old `if (!user) → /api/login` effect fired during that
  // auth-loading window (user is briefly undefined) and bounced the page to the
  // OIDC endpoint — the reported "IOC page needs a refresh every time".

  // Debounce search query to avoid firing API calls on every keystroke
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(searchQuery), 350);
    return () => clearTimeout(t);
  }, [searchQuery]);

  // Fetch IOCs from API
  // The list's filters, as the list route and the export route both read them.
  const iocListParams = () => {
    const params = new URLSearchParams();
    if (debouncedSearch) params.append('search', debouncedSearch);
    if (typeFilter !== 'all') params.append('type', typeFilter);
    if (threatLevelFilter !== 'all') params.append('threatLevel', threatLevelFilter);
    return params;
  };
  // The list answers X-Total-Count; read it so the page can say how many
  // indicators are on the server beyond the rows it loaded (5,000 by default).
  const { data: iocsPage, isLoading: iocsLoading, error: iocsError } = useQuery<{ items: any[]; total: number }>({
    queryKey: ['/api/iocs', debouncedSearch, typeFilter, threatLevelFilter],
    queryFn: async () => {
      const r = await apiRequest(`/api/iocs?${iocListParams().toString()}`, "GET");
      if (!r.ok) throw new Error(`Failed to fetch IOCs: ${r.status}`);
      const items = await r.json();
      const total = parseInt(r.headers.get("X-Total-Count") || "0", 10);
      return { items: Array.isArray(items) ? items : [], total: Number.isFinite(total) ? total : 0 };
    }
  });
  const iocsData = useMemo(() => iocsPage?.items ?? [], [iocsPage]);
  const iocsTotal = iocsPage?.total ?? iocsData.length;

  // Transform API data to match component interface. Memoized: this allocates
  // two Dates per row for up to 5,000 rows, and running it on EVERY render
  // (each keystroke, dialog toggle, etc.) was a visible source of typing lag.
  const iocs = useMemo(() => (Array.isArray(iocsData) ? iocsData.map((ioc: any) => ({
    ...ioc,
    firstSeen: new Date(ioc.createdAt),
    lastSeen: new Date(ioc.lastSeen || ioc.updatedAt),
    isActive: ioc.isActive !== false,
    tlp: ioc.tlp || 'green' as const,
    detectionCount: ioc.detectionCount || 0,
    falsePositiveCount: ioc.falsePositiveCount || 0,
    tags: Array.isArray(ioc.tags) ? ioc.tags : [],
  })) : []), [iocsData]);

  // Fetch MISP configurations from API
  const { data: mispConfigs = [] as any[], isLoading: mispLoading, isError: mispError } = useQuery<any[]>({
    queryKey: ['/api/misp-configs'],
    queryFn: () => apiJson('/api/misp-configs')
  });

  // Fetch reference sets from API
  const { data: refSetsData = [], isLoading: refSetsLoading, isError: refSetsError } = useQuery({
    queryKey: ['/api/reference-sets'],
    queryFn: () => apiJson('/api/reference-sets')
  });

  // Transform API data to match component interface
  const refSets = Array.isArray(refSetsData) ? refSetsData.map((refSet: any) => ({
    ...refSet,
    createdAt: new Date(refSet.createdAt),
    updatedAt: new Date(refSet.updatedAt),
    iocCount: refSet.iocCount || 0,
    subscriberCount: refSet.subscriberCount || 0,
    owner: refSet.createdBy || 'Unknown'
  })) : [];

  // IOC and Reference Set mutations
  const createIocMutation = useMutation({
    mutationFn: (data: any) => apiJson('/api/iocs', 'POST', data),
    onSuccess: (_created, data: any) => {
      queryClient.invalidateQueries({ queryKey: ['/api/iocs'] });
      resetIocDialog();
      toast({ title: "IOC Added", description: `Successfully added ${data.type} indicator: ${data.value}` });
    },
    onError: (error: any) => {
      toast({ title: "Failed to create IOC", description: error?.message || 'Operation failed', variant: "destructive" });
    }
  });

  const updateIocMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: any }) => apiJson(`/api/iocs/${id}`, 'PATCH', data),
    onSuccess: (_updated, { data }) => {
      queryClient.invalidateQueries({ queryKey: ['/api/iocs'] });
      resetIocDialog();
      toast({ title: "IOC Updated", description: `Successfully updated ${data.type} indicator: ${data.value}` });
    },
    onError: (error: any) => {
      toast({ title: "Failed to update IOC", description: error?.message || 'Operation failed', variant: "destructive" });
    }
  });

  const createRefSetMutation = useMutation({
    mutationFn: (data: any) => apiJson('/api/reference-sets', 'POST', data),
    onSuccess: (_created, data: any) => {
      queryClient.invalidateQueries({ queryKey: ['/api/reference-sets'] });
      resetRefSetDialog();
      toast({ title: "Reference Set Created", description: `Successfully created reference set: ${data.name}` });
    },
    onError: (error: any) => {
      toast({ title: "Failed to create reference set", description: error?.message || 'Operation failed', variant: "destructive" });
    }
  });

  const updateRefSetMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: any }) => apiJson(`/api/reference-sets/${id}`, 'PATCH', data),
    onSuccess: (_updated, { data }) => {
      queryClient.invalidateQueries({ queryKey: ['/api/reference-sets'] });
      resetRefSetDialog();
      toast({ title: "Reference Set Updated", description: `Successfully updated reference set: ${data.name}` });
    },
    onError: (error: any) => {
      toast({ title: "Failed to update reference set", description: error?.message || 'Operation failed', variant: "destructive" });
    }
  });

  // MISP mutations
  const createMispMutation = useMutation({
    mutationFn: (data: any) => apiJson('/api/misp-configs', 'POST', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/misp-configs'] });
      setShowAddMisp(false);
      setNewMispConfig({ name: "", url: "", apiKey: "", description: "", isActive: true });
      toast({ title: "MISP configuration created successfully" });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) return;
      toast({ title: "Failed to create MISP configuration", description: error?.message || 'Operation failed', variant: "destructive" });
    }
  });

  const testMispMutation = useMutation({
    mutationFn: (configId: string) => apiJson<{ success: boolean; version?: string; message?: string }>(`/api/misp-configs/${configId}/test`, 'POST'),
    onSuccess: (data: any) => {
      if (data.success) {
        toast({ title: "MISP connection successful", description: `Connected to MISP version ${data.version || 'Unknown'}` });
      } else {
        toast({ title: "MISP connection failed", description: data.message, variant: "destructive" });
      }
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) return;
      toast({ title: "Connection test failed", description: error?.message || 'Operation failed', variant: "destructive" });
    }
  });

  const syncMispMutation = useMutation({
    mutationFn: (configId: string) => apiJson<{ success: boolean; syncedCount?: number; message?: string }>(`/api/misp-configs/${configId}/sync`, 'POST'),
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ['/api/iocs'] });
      queryClient.invalidateQueries({ queryKey: ['/api/misp-configs'] });
      toast(mispOutcome("sync", data)); // reads success, partial AND errors[]
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) return;
      toast({ title: "Sync failed", description: error?.message || 'Operation failed', variant: "destructive" });
    }
  });

  const [newMispConfig, setNewMispConfig] = useState({
    name: "",
    url: "",
    apiKey: "",
    description: "",
    isActive: true
  });

  const addMispConfig = () => {
    if (!newMispConfig.name.trim() || !newMispConfig.url.trim() || !newMispConfig.apiKey.trim()) {
      toast({ title: "Please fill in all required fields", variant: "destructive" });
      return;
    }
    createMispMutation.mutate(newMispConfig);
  };

  const [bulkIOCText, setBulkIOCText] = useState("");

  const getIOCIcon = (type: string) => {
    switch (type) {
      case 'IP': return <Network className="h-4 w-4" />;
      case 'Domain': case 'URL': return <ExternalLink className="h-4 w-4" />;
      case 'Hash': return <Hash className="h-4 w-4" />;
      case 'Email': return <Mail className="h-4 w-4" />;
      case 'Registry': return <Settings className="h-4 w-4" />;
      case 'File': return <Database className="h-4 w-4" />;
      default: return <Target className="h-4 w-4" />;
    }
  };

  const getThreatLevelColor = (level: string) => {
    switch (level) {
      case 'critical': return 'text-red-600 bg-red-50 dark:bg-red-900/20';
      case 'high': return 'text-orange-600 bg-orange-50 dark:bg-orange-900/20';
      case 'medium': return 'text-yellow-600 bg-yellow-50 dark:bg-yellow-900/20';
      case 'low': return 'text-green-600 bg-green-50 dark:bg-green-900/20';
      default: return 'text-muted-foreground bg-muted';
    }
  };

  const getTLPColor = (tlp: string) => {
    switch (tlp) {
      case 'red': return 'bg-red-600 text-zinc-50';
      case 'amber': return 'bg-amber-500 text-amber-950';
      case 'green': return 'bg-green-600 text-zinc-50';
      case 'white': return 'bg-muted text-foreground';
      default: return 'bg-muted text-foreground';
    }
  };

  // The query above already sends search/type/threatLevel to the server, which
  // applies them across the WHOLE table. Re-applying them here could only narrow the
  // rows already received, so it cost a full re-scan per render and still missed
  // matches beyond the response cap. `iocs` IS the filtered set.
  const filteredIOCs = iocs;

  // Stat-card counts in one memoized pass instead of two full scans per render.
  const iocStats = useMemo(() => ({
    active: iocs.filter(ioc => ioc.isActive).length,
    critical: iocs.filter(ioc => ioc.threatLevel === 'critical').length,
  }), [iocs]);

  // Cap what we render to the DOM. The /api/iocs endpoint returns up to 5,000 rows
  // (2,000 on the search path) and each IOC renders as a heavy <Card> (multiple
  // badges, a tag sub-map, action buttons); mapping thousands of them at once with
  // no virtualization froze the page on a feed-heavy tenant. Render the first N and
  // tell the user to narrow the filter to see the rest.
  const MAX_RENDERED_IOCS = 100;
  const visibleIOCs = filteredIOCs.slice(0, MAX_RENDERED_IOCS);

  const addIOC = () => {
    // The dialog only writes fields the user actually edits into `newIOC`; the rest
    // display from `editingIOC`. Merge so an edit that changes one field keeps the
    // others, and so create-mode still requires value+source.
    const eff = {
      type: (newIOC.type ?? editingIOC?.type) as IOCEntry['type'],
      value: newIOC.value ?? editingIOC?.value,
      confidence: newIOC.confidence ?? editingIOC?.confidence ?? 80,
      source: newIOC.source ?? editingIOC?.source,
      tags: newIOC.tags ?? editingIOC?.tags ?? [],
      description: newIOC.description ?? editingIOC?.description ?? '',
      threatLevel: (newIOC.threatLevel ?? editingIOC?.threatLevel) as IOCEntry['threatLevel'],
      isActive: newIOC.isActive ?? editingIOC?.isActive ?? true,
      tlp: (newIOC.tlp ?? editingIOC?.tlp) as IOCEntry['tlp'],
    };
    if (!eff.value || !eff.source) {
      toast({
        title: "Missing Information",
        description: "Please provide IOC value and source",
        variant: "destructive"
      });
      return;
    }

    const payload = {
      type: eff.type,
      value: eff.value,
      confidence: eff.confidence,
      source: eff.source,
      tags: eff.tags,
      description: eff.description,
      threatLevel: eff.threatLevel,
      isActive: eff.isActive,
      tlp: eff.tlp,
    };

    if (editingIOC) {
      // Update the existing record — the old code always POSTed, creating a duplicate.
      updateIocMutation.mutate({ id: editingIOC.id, data: payload });
    } else {
      createIocMutation.mutate(payload);
    }
    // Close, reset and report in the mutation's onSuccess — not here, before the
    // server has answered.
  };

  const addRefSet = () => {
    // Merge edited fields over the record being edited (same pattern as addIOC).
    const eff = {
      name: newRefSet.name ?? editingRefSet?.name,
      description: newRefSet.description ?? editingRefSet?.description,
      category: newRefSet.category ?? editingRefSet?.category ?? "General",
      isPublic: newRefSet.isPublic ?? editingRefSet?.isPublic ?? false,
      tags: newRefSet.tags ?? editingRefSet?.tags ?? [],
    };
    if (!eff.name || !eff.description) {
      toast({
        title: "Missing Information",
        description: "Please provide reference set name and description",
        variant: "destructive"
      });
      return;
    }

    const payload = {
      name: eff.name,
      description: eff.description,
      category: eff.category,
      isPublic: eff.isPublic,
      tags: eff.tags,
    };

    if (editingRefSet) {
      // Update the existing record — the old code always POSTed, creating a duplicate.
      updateRefSetMutation.mutate({ id: editingRefSet.id, data: payload });
    } else {
      createRefSetMutation.mutate(payload);
    }
    // Close, reset and report in the mutation's onSuccess — not here.
  };

  const [bulkImporting, setBulkImporting] = useState(false);

  // Classify before the dotted-domain test, otherwise every URL and every dotted
  // hash lands in the Domain bucket.
  const classifyIocLine = (v: string): IOCEntry['type'] => {
    if (/^https?:\/\//i.test(v)) return 'URL';
    if (v.includes('@')) return 'Email';
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return 'IP';
    if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(v)) return 'Hash';
    if (v.includes('.')) return 'Domain';
    return 'IP';
  };

  const processBulkIOCs = async () => {
    if (!bulkIOCText.trim()) return;

    const lines = Array.from(new Set(
      bulkIOCText.trim().split('\n').map(l => l.trim()).filter(Boolean)
    ));
    if (lines.length === 0) return;

    setBulkIOCText("");
    setShowImportModal(false);
    setBulkImporting(true);

    let succeeded = 0;
    const failed: string[] = [];

    // Post directly rather than through createIocMutation: that mutation invalidates
    // /api/iocs and raises a toast per call, so a 500-line paste triggered 500 full
    // list refetches and up to 500 stacked error toasts. Run a bounded worker pool
    // (serial was one round trip per line) and refresh the list exactly once.
    const CONCURRENCY = 8;
    let cursor = 0;
    const worker = async () => {
      while (cursor < lines.length) {
        const value = lines[cursor++];
        try {
          await apiJson('/api/iocs', 'POST', {
            type: classifyIocLine(value),
            value,
            confidence: 75,
            source: "Bulk Import",
            tags: ["bulk-import"],
            description: "Imported via bulk upload",
            threatLevel: "medium",
            isActive: true,
            tlp: "white",
          });
          succeeded++;
        } catch {
          failed.push(value);
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, lines.length) }, worker));

    queryClient.invalidateQueries({ queryKey: ['/api/iocs'] });
    setBulkImporting(false);

    if (failed.length === 0) {
      toast({
        title: "Bulk Import Complete",
        description: `Successfully imported ${succeeded} IOC${succeeded !== 1 ? 's' : ''}.`,
      });
    } else {
      toast({
        title: `Imported ${succeeded} of ${lines.length} IOCs`,
        description: `${failed.length} failed: ${failed.slice(0, 3).join(', ')}${failed.length > 3 ? ` and ${failed.length - 3} more` : ''}`,
        variant: "destructive",
      });
    }
  };

  // Export is the SERVER's export of the filtered set (up to 100,000 rows,
  // every cell defanged there, with an audit record), not a CSV of the rows
  // loaded in the browser: the old one wrote at most the 5,000 loaded rows and
  // toasted that count as complete. includeInactive mirrors the list, which
  // shows active and inactive rows alike.
  const exportIOCs = async () => {
    const params = iocListParams();
    params.set("format", "csv");
    params.set("includeInactive", "true");
    try {
      const r = await apiRequest(`/api/soc/iocs/export?${params.toString()}`, "GET");
      if (!r.ok) throw new Error(`Export failed: ${r.status}`);
      const csvContent = await r.text();
      const rows = parseInt(r.headers.get("X-Export-Row-Count") || "", 10);
      const truncated = r.headers.get("X-Export-Truncated") === "true";

      const blob = new Blob([csvContent], { type: 'text/csv' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `iocs_export_${new Date().toISOString().split('T')[0]}.csv`;
      a.click();
      window.URL.revokeObjectURL(url);

      toast({
        title: truncated ? "Export Truncated" : "Export Complete",
        description: truncated
          ? `Exported the first ${rows.toLocaleString()} matching IOCs — the export ceiling. Narrow the filters to export the rest.`
          : `Exported ${Number.isFinite(rows) ? rows.toLocaleString() : "the matching"} IOCs to CSV`,
        variant: truncated ? "destructive" : undefined,
      });
    } catch (e: any) {
      toast({ title: "Export Failed", description: e?.message ?? String(e), variant: "destructive" });
    }
  };

  const copyIOC = (value: string) => {
    void copyText(value).then((ok) => {
      if (ok) toast({ title: "Copied", description: "IOC value copied to clipboard" });
      else toast({ title: "Copy failed", description: "Clipboard is unavailable in this browser.", variant: "destructive" });
    });
  };

  return (
    <RoleGuard minimum="analyst" fallback="page">
    <div className="bg-background">
      {/* Header */}
      <header className="border-b bg-card shadow-sm">
        <div className="container mx-auto px-4 py-4 flex justify-between items-center">
          <div className="flex items-center space-x-4">
            <Button variant="ghost" size="sm" onClick={() => window.history.back()}>
              <ArrowLeft className="h-4 w-4 mr-2" />
              Back to Dashboard
            </Button>
            <div className="flex items-center space-x-2">
              <Target className="h-8 w-8 text-red-600" />
              <h1 className="text-2xl font-bold text-foreground">
                IOC Management
              </h1>
            </div>
          </div>
          <div className="flex space-x-2">
            {/* Create/import require content_developer server-side (POST /api/iocs);
                analysts keep read + export only. */}
            <ContentDevOnly>
              <Button variant="outline" onClick={() => setShowImportModal(true)}>
                <Upload className="h-4 w-4 mr-2" />
                Import
              </Button>
            </ContentDevOnly>
            <Button variant="outline" onClick={() => void exportIOCs()} data-testid="button-export-iocs">
              <Download className="h-4 w-4 mr-2" />
              Export
            </Button>
            <ContentDevOnly>
              <Button onClick={() => { setEditingIOC(null); setNewIOC({ type: "IP", confidence: 80, threatLevel: "medium", isActive: true, tlp: "white", tags: [] }); setShowAddIOC(true); }}>
                <Plus className="h-4 w-4 mr-2" />
                Add IOC
              </Button>
            </ContentDevOnly>
          </div>
        </div>
      </header>

      <main className="container mx-auto px-4 py-8">
        {/* Overview Stats */}
        <div className="grid md:grid-cols-4 gap-4 mb-8">
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center space-x-2">
                <Target className="h-5 w-5 text-red-600" />
                <div>
                  <p className="text-sm font-medium text-muted-foreground">Total IOCs</p>
                  <p className="text-lg font-bold text-red-600">{iocs.length}</p>
                </div>
              </div>
            </CardContent>
          </Card>
          
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center space-x-2">
                <CheckCircle className="h-5 w-5 text-green-600" />
                <div>
                  <p className="text-sm font-medium text-muted-foreground">Active IOCs</p>
                  <p className="text-lg font-bold text-green-600">{iocStats.active}</p>
                </div>
              </div>
            </CardContent>
          </Card>
          
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center space-x-2">
                <AlertTriangle className="h-5 w-5 text-orange-600" />
                <div>
                  <p className="text-sm font-medium text-muted-foreground">Critical Level</p>
                  <p className="text-lg font-bold text-orange-600">{iocStats.critical}</p>
                </div>
              </div>
            </CardContent>
          </Card>
          
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center space-x-2">
                <Database className="h-5 w-5 text-blue-600" />
                <div>
                  <p className="text-sm font-medium text-muted-foreground">Reference Sets</p>
                  <p className="text-lg font-bold text-blue-600">{refSets.length}</p>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        <Tabs value={activeTab} onValueChange={setActiveTab}>
          <TabsList className="grid w-full grid-cols-3">
            <TabsTrigger value="iocs">IOCs ({iocs.length})</TabsTrigger>
            <TabsTrigger value="misp" data-testid="tab-misp">MISP Integration</TabsTrigger>
            <TabsTrigger value="refsets">Reference Sets ({refSets.length})</TabsTrigger>
          </TabsList>

          <TabsContent value="iocs" className="space-y-6">
            {/* Search and Filters */}
            <Card>
              <CardContent className="p-6">
                <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                  <div className="md:col-span-2">
                    <div className="relative">
                      <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                      <Input
                        placeholder="Search IOCs..."
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        className="pl-10"
                      />
                    </div>
                  </div>
                  <div>
                    <Select value={typeFilter} onValueChange={setTypeFilter}>
                      <SelectTrigger>
                        <SelectValue placeholder="Filter by type" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Types</SelectItem>
                        <SelectItem value="IP">IP Address</SelectItem>
                        <SelectItem value="Domain">Domain</SelectItem>
                        <SelectItem value="URL">URL</SelectItem>
                        <SelectItem value="Hash">Hash</SelectItem>
                        <SelectItem value="Email">Email</SelectItem>
                        <SelectItem value="Registry">Registry</SelectItem>
                        <SelectItem value="File">File</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <Select value={threatLevelFilter} onValueChange={setThreatLevelFilter}>
                      <SelectTrigger>
                        <SelectValue placeholder="Filter by threat level" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Levels</SelectItem>
                        <SelectItem value="critical">Critical</SelectItem>
                        <SelectItem value="high">High</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="low">Low</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* IOCs List */}
            <div className="space-y-4">
              {iocsError ? (
                <div className="text-center py-8 text-red-500">
                  Failed to load indicators. Please try refreshing.
                </div>
              ) : iocsLoading ? (
                <div className="text-center py-8 text-muted-foreground">Loading indicators...</div>
              ) : null}
              {!iocsLoading && !iocsError && filteredIOCs.length > visibleIOCs.length && (
                <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-700 dark:text-amber-400">
                  Showing the first {visibleIOCs.length} of {filteredIOCs.length} loaded indicators{iocsTotal > filteredIOCs.length ? ` (${iocsTotal.toLocaleString()} on the server)` : ""}. Use search or the type / threat-level filters to narrow the list; Export covers every matching indicator on the server.
                </div>
              )}
              {!iocsLoading && !iocsError && visibleIOCs.map((ioc) => (
                <Card key={ioc.id} className="hover:shadow-md transition-shadow">
                  <CardContent className="p-6">
                    <div className="flex items-start justify-between">
                      <div className="flex items-start space-x-4 flex-1">
                        <div className="flex-shrink-0">
                          {getIOCIcon(ioc.type)}
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center space-x-2 mb-2">
                            <Badge variant="outline">{ioc.type}</Badge>
                            <Badge className={getThreatLevelColor(ioc.threatLevel)}>
                              {(ioc.threatLevel || 'unknown').toUpperCase()}
                            </Badge>
                            <Badge className={getTLPColor(ioc.tlp)}>
                              TLP:{(ioc.tlp || 'white').toUpperCase()}
                            </Badge>
                            {!ioc.isActive && (
                              <Badge variant="secondary">INACTIVE</Badge>
                            )}
                            {ioc.mispEventId && (
                              <Badge variant="outline" className="bg-purple-50 text-purple-600 dark:bg-purple-900/20">
                                MISP
                              </Badge>
                            )}
                          </div>
                          
                          <h4 className="font-mono text-lg font-medium text-foreground mb-2">
                            {ioc.value}
                          </h4>
                          
                          {ioc.description && (
                            <p className="text-sm text-muted-foreground mb-3">
                              {ioc.description}
                            </p>
                          )}
                          
                          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                            <div>
                              <span className="font-medium">Confidence:</span> {ioc.confidence}%
                            </div>
                            <div>
                              <span className="font-medium">Source:</span> {ioc.source}
                            </div>
                            <div>
                              <span className="font-medium">Detections:</span> {ioc.detectionCount}
                            </div>
                            <div>
                              <span className="font-medium">False Positives:</span> {ioc.falsePositiveCount}
                            </div>
                          </div>
                          
                          <div className="flex items-center justify-between mt-3">
                            <div className="flex flex-wrap gap-1">
                              {ioc.tags.map((tag: string) => (
                                <Badge key={tag} variant="secondary" className="text-xs">
                                  {tag}
                                </Badge>
                              ))}
                            </div>
                            <div className="text-xs text-muted-foreground">
                              <Clock className="h-3 w-3 inline mr-1" />
                              Last seen: {ioc.lastSeen && !isNaN(new Date(ioc.lastSeen).getTime()) ? new Date(ioc.lastSeen).toLocaleDateString() : "—"}
                            </div>
                          </div>
                        </div>
                      </div>
                      
                      <div className="flex items-center space-x-2 ml-4">
                        <div className="text-right">
                          <div className="text-2xl font-bold text-red-600">{ioc.confidence}</div>
                          <div className="text-xs text-muted-foreground">Confidence</div>
                        </div>
                        <div className="flex flex-col space-y-1">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => copyIOC(ioc.value)}
                            aria-label={`Copy indicator ${ioc.value}`}
                            title="Copy indicator value"
                          >
                            <Copy className="h-3 w-3" />
                          </Button>
                          <ContentDevOnly>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              setEditingIOC(ioc);
                              // Seed the form from the record. `newIOC` is otherwise
                              // pre-filled with create defaults (type "IP", …), which
                              // would both display and save over the edited record's
                              // real values.
                              setNewIOC({
                                type: ioc.type, value: ioc.value, confidence: ioc.confidence,
                                source: ioc.source, tags: ioc.tags, description: ioc.description,
                                threatLevel: ioc.threatLevel, isActive: ioc.isActive, tlp: ioc.tlp,
                              });
                              setShowAddIOC(true);
                            }}
                            aria-label={`Edit indicator ${ioc.value}`}
                            title="Edit indicator"
                          >
                            <Edit className="h-3 w-3" />
                          </Button>
                          </ContentDevOnly>
                        </div>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}
              
              {!iocsLoading && !iocsError && filteredIOCs.length === 0 && (
                <Card className="text-center py-12">
                  <CardContent>
                    <Target className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
                    <h3 className="text-lg font-semibold text-foreground mb-2">
                      No IOCs Found
                    </h3>
                    <p className="text-muted-foreground mb-4">
                      {searchQuery || typeFilter !== "all" || threatLevelFilter !== "all"
                        ? "No IOCs match your current filters."
                        : "No indicators of compromise have been added yet."}
                    </p>
                    <ContentDevOnly>
                      <Button onClick={() => { setEditingIOC(null); setNewIOC({ type: "IP", confidence: 80, threatLevel: "medium", isActive: true, tlp: "white", tags: [] }); setShowAddIOC(true); }}>
                        <Plus className="h-4 w-4 mr-2" />
                        Add Your First IOC
                      </Button>
                    </ContentDevOnly>
                  </CardContent>
                </Card>
              )}
            </div>
          </TabsContent>

          <TabsContent value="misp" className="space-y-6">
            <div className="flex justify-between items-center">
              <div>
                <h3 className="text-lg font-medium">MISP Configuration</h3>
                <p className="text-sm text-muted-foreground">
                  Configure connections to MISP instances for automatic IOC synchronization
                </p>
              </div>
              <Button 
                onClick={() => setShowAddMisp(true)}
                className="flex items-center gap-2"
                data-testid="button-add-misp"
              >
                <Plus className="h-4 w-4" />
                Add MISP Instance
              </Button>
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              {mispError ? (
                <div className="col-span-full p-6">
                  <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
                    Failed to load MISP configurations. Please refresh the page.
                  </div>
                </div>
              ) : mispLoading ? (
                <div className="col-span-full text-center py-8">Loading MISP configurations...</div>
              ) : mispConfigs.length === 0 ? (
                <div className="col-span-full text-center py-8 text-muted-foreground">
                  <Settings className="h-12 w-12 mx-auto mb-4 text-muted-foreground" />
                  <h3 className="text-lg font-medium mb-2">No MISP Configurations</h3>
                  <p className="text-sm mb-4">Connect to MISP instances to automatically sync threat intelligence IOCs</p>
                </div>
              ) : (
                Array.isArray(mispConfigs) && mispConfigs.map((config: any) => (
                  <Card key={config.id} className="hover:shadow-md transition-shadow" data-testid={`card-misp-${config.id}`}>
                    <CardHeader>
                      <div className="flex items-center justify-between">
                        <CardTitle className="flex items-center gap-2" data-testid={`text-misp-name-${config.id}`}>
                          <Settings className="h-5 w-5" />
                          {config.name}
                        </CardTitle>
                        <Badge variant={config.isActive ? "default" : "secondary"}>
                          {config.isActive ? "Active" : "Inactive"}
                        </Badge>
                      </div>
                    </CardHeader>
                    <CardContent>
                      <div className="space-y-3">
                        <div className="text-sm">
                          <span className="text-muted-foreground">URL:</span>
                          <span className="ml-2 font-mono text-xs" data-testid={`text-misp-url-${config.id}`}>
                            {config.url}
                          </span>
                        </div>
                        {config.description && (
                          <div className="text-sm">
                            <span className="text-muted-foreground">Description:</span>
                            <p className="mt-1 text-muted-foreground" data-testid={`text-misp-description-${config.id}`}>
                              {config.description}
                            </p>
                          </div>
                        )}
                        {config.lastSync && !isNaN(new Date(config.lastSync).getTime()) && (
                          <div className="text-sm">
                            <span className="text-muted-foreground">Last Sync:</span>
                            <span className="ml-2" data-testid={`text-last-sync-${config.id}`}>
                              {config.lastSync && !isNaN(new Date(config.lastSync).getTime()) ? new Date(config.lastSync).toLocaleString() : "—"}
                            </span>
                          </div>
                        )}
                        <div className="flex flex-wrap gap-2 pt-2">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => testMispMutation.mutate(config.id)}
                            disabled={testMispMutation.isPending && testMispMutation.variables === config.id}
                            data-testid={`button-test-misp-${config.id}`}
                          >
                            <CheckCircle className="h-3 w-3 mr-1" />
                            Test
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => syncMispMutation.mutate(config.id)}
                            disabled={syncMispMutation.isPending && syncMispMutation.variables === config.id}
                            data-testid={`button-sync-misp-${config.id}`}
                          >
                            <Download className="h-3 w-3 mr-1" />
                            Sync All
                          </Button>
                          <Button
                            size="sm"
                            onClick={() => {
                              setSelectedMispConfig(config);
                              setShowMispBrowser(true);
                            }}
                            data-testid={`button-browse-misp-${config.id}`}
                          >
                            <Search className="h-3 w-3 mr-1" />
                            Browse Events
                          </Button>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                ))
              )}
            </div>
          </TabsContent>

          <TabsContent value="refsets" className="space-y-6">
            <div className="flex justify-between items-center">
              <div>
                <h2 className="text-xl font-semibold text-foreground">Reference Sets</h2>
                <p className="text-muted-foreground">Organize and share IOC collections</p>
              </div>
              <ContentDevOnly>
                <Button onClick={() => { setEditingRefSet(null); setNewRefSet({ category: "General", isPublic: false, tags: [] }); setShowAddRefSet(true); }}>
                  <Plus className="h-4 w-4 mr-2" />
                  Create Reference Set
                </Button>
              </ContentDevOnly>
            </div>

            {refSetsError && (
              <div className="p-6">
                <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
                  Failed to load reference sets. Please refresh the page.
                </div>
              </div>
            )}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
              {refSets.map((refSet) => (
                <Card key={refSet.id} className="hover:shadow-md transition-shadow">
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <CardTitle className="text-lg">{refSet.name}</CardTitle>
                      <div className="flex space-x-1">
                        <Badge variant={refSet.isPublic ? "default" : "secondary"}>
                          {refSet.isPublic ? <Globe className="h-3 w-3 mr-1" /> : <Shield className="h-3 w-3 mr-1" />}
                          {refSet.isPublic ? "Public" : "Private"}
                        </Badge>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <p className="text-sm text-muted-foreground mb-4">
                      {refSet.description}
                    </p>
                    
                    <div className="space-y-3">
                      <div className="grid grid-cols-2 gap-4 text-sm">
                        <div>
                          <span className="font-medium">IOCs:</span> {refSet.iocCount}
                        </div>
                        <div>
                          <span className="font-medium">Subscribers:</span> {refSet.subscriberCount}
                        </div>
                        <div>
                          <span className="font-medium">Category:</span> {refSet.category}
                        </div>
                        <div>
                          <span className="font-medium">Owner:</span> {refSet.owner}
                        </div>
                      </div>
                      
                      <div className="flex flex-wrap gap-1">
                        {refSet.tags.map((tag: string) => (
                          <Badge key={tag} variant="outline" className="text-xs">
                            {tag}
                          </Badge>
                        ))}
                      </div>
                      
                      <div className="text-xs text-muted-foreground pt-2 border-t">
                        <div>Created: {refSet.createdAt && !isNaN(new Date(refSet.createdAt).getTime()) ? new Date(refSet.createdAt).toLocaleDateString() : "—"}</div>
                        <div>Updated: {refSet.updatedAt && !isNaN(new Date(refSet.updatedAt).getTime()) ? new Date(refSet.updatedAt).toLocaleDateString() : "—"}</div>
                      </div>
                      
                      <div className="flex space-x-2 pt-2">
                        <Button
                          size="sm"
                          variant="outline"
                          className="flex-1"
                          onClick={() => { setViewingRefSet(refSet); setShowViewRefSet(true); }}
                        >
                          <Eye className="h-3 w-3 mr-1" />
                          View
                        </Button>
                        <ContentDevOnly>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              setEditingRefSet(refSet);
                              setNewRefSet({
                                name: refSet.name, description: refSet.description,
                                category: refSet.category, isPublic: refSet.isPublic, tags: refSet.tags,
                              });
                              setShowAddRefSet(true);
                            }}
                            aria-label="Edit reference set"
                            title="Edit reference set"
                          >
                            <Edit className="h-3 w-3" />
                          </Button>
                        </ContentDevOnly>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
            
            {refSets.length === 0 && (
              <Card className="text-center py-12">
                <CardContent>
                  <Database className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
                  <h3 className="text-lg font-semibold text-foreground mb-2">
                    No Reference Sets
                  </h3>
                  <p className="text-muted-foreground mb-4">
                    Create your first reference set to organize IOCs into collections.
                  </p>
                  <ContentDevOnly>
                    <Button onClick={() => { setEditingRefSet(null); setNewRefSet({ category: "General", isPublic: false, tags: [] }); setShowAddRefSet(true); }}>
                      <Plus className="h-4 w-4 mr-2" />
                      Create Reference Set
                    </Button>
                  </ContentDevOnly>
                </CardContent>
              </Card>
            )}
          </TabsContent>
        </Tabs>

        {/* Add/Edit IOC Modal */}
        <Dialog open={showAddIOC} onOpenChange={setShowAddIOC}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle>
                {editingIOC ? "Edit IOC" : "Add New IOC"}
              </DialogTitle>
            </DialogHeader>
            <div className="space-y-4 max-h-96 overflow-y-auto">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <Label htmlFor="type">Type</Label>
                  <Select 
                    value={newIOC.type || editingIOC?.type} 
                    onValueChange={(value) => setNewIOC({...newIOC, type: value as IOCEntry['type']})}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="IP">IP Address</SelectItem>
                      <SelectItem value="Domain">Domain</SelectItem>
                      <SelectItem value="URL">URL</SelectItem>
                      <SelectItem value="Hash">File Hash</SelectItem>
                      <SelectItem value="Email">Email</SelectItem>
                      <SelectItem value="Registry">Registry Key</SelectItem>
                      <SelectItem value="File">File Path</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Label htmlFor="threatLevel">Threat Level</Label>
                  <Select 
                    value={newIOC.threatLevel || editingIOC?.threatLevel} 
                    onValueChange={(value) => setNewIOC({...newIOC, threatLevel: value as IOCEntry['threatLevel']})}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="low">Low</SelectItem>
                      <SelectItem value="medium">Medium</SelectItem>
                      <SelectItem value="high">High</SelectItem>
                      <SelectItem value="critical">Critical</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              
              <div>
                <Label htmlFor="value">IOC Value</Label>
                <Input 
                  id="value"
                  value={newIOC.value || editingIOC?.value || ''}
                  onChange={(e) => setNewIOC({...newIOC, value: e.target.value})}
                  placeholder={`Enter ${newIOC.type || 'IOC'} value`}
                />
              </div>
              
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <Label htmlFor="source">Source</Label>
                  <Input 
                    id="source"
                    value={newIOC.source || editingIOC?.source || ''}
                    onChange={(e) => setNewIOC({...newIOC, source: e.target.value})}
                    placeholder="e.g., MISP, VirusTotal, Custom"
                  />
                </div>
                <div>
                  <Label htmlFor="confidence">Confidence (%)</Label>
                  <NumberInput
                    id="confidence"
                    min={0}
                    max={100}
                    value={newIOC.confidence || editingIOC?.confidence || 80}
                    onValueChange={(v) => setNewIOC({...newIOC, confidence: v})}
                    fallback={80}
                  />
                </div>
              </div>
              
              <div>
                <Label htmlFor="tlp">TLP Classification</Label>
                <Select 
                  value={newIOC.tlp || editingIOC?.tlp} 
                  onValueChange={(value) => setNewIOC({...newIOC, tlp: value as IOCEntry['tlp']})}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="white">TLP:WHITE</SelectItem>
                    <SelectItem value="green">TLP:GREEN</SelectItem>
                    <SelectItem value="amber">TLP:AMBER</SelectItem>
                    <SelectItem value="red">TLP:RED</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              
              <div>
                <Label htmlFor="description">Description</Label>
                <Textarea 
                  id="description"
                  value={newIOC.description || editingIOC?.description || ''}
                  onChange={(e) => setNewIOC({...newIOC, description: e.target.value})}
                  placeholder="Optional description of the indicator"
                  rows={3}
                />
              </div>
              
              <div>
                <Label htmlFor="tags">Tags (comma-separated)</Label>
                <Input 
                  id="tags"
                  value={newIOC.tags?.join(', ') || editingIOC?.tags?.join(', ') || ''}
                  onChange={(e) => setNewIOC({...newIOC, tags: e.target.value.split(',').map(tag => tag.trim()).filter(Boolean)})}
                  placeholder="malware, apt29, russia"
                />
              </div>
              
              <div className="flex items-center space-x-2">
                <Switch
                  id="active"
                  checked={newIOC.isActive ?? editingIOC?.isActive ?? true}
                  onCheckedChange={(checked) => setNewIOC({...newIOC, isActive: checked})}
                />
                <Label htmlFor="active">Active indicator</Label>
              </div>
            </div>
            
            <div className="flex justify-end space-x-2 pt-4">
              <Button 
                variant="outline" 
                onClick={() => {
                  setShowAddIOC(false);
                  setEditingIOC(null);
                  setNewIOC({ type: "IP", confidence: 80, threatLevel: "medium", isActive: true, tlp: "white", tags: [] });
                }}
              >
                Cancel
              </Button>
              <Button onClick={addIOC}>
                {editingIOC ? "Update IOC" : "Add IOC"}
              </Button>
            </div>
          </DialogContent>
        </Dialog>

        {/* View Reference Set Modal */}
        <Dialog open={showViewRefSet} onOpenChange={setShowViewRefSet}>
          <DialogContent className="max-w-lg">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Eye className="h-5 w-5" />
                {viewingRefSet?.name}
              </DialogTitle>
            </DialogHeader>
            {viewingRefSet && (
              <div className="space-y-4 mt-2">
                <p className="text-sm text-muted-foreground">{viewingRefSet.description}</p>
                <div className="grid grid-cols-2 gap-3 text-sm">
                  <div><span className="font-medium">Category:</span> <Badge variant="outline">{viewingRefSet.category}</Badge></div>
                  <div><span className="font-medium">Visibility:</span> {viewingRefSet.isPublic ? "Public" : "Private"}</div>
                  <div><span className="font-medium">IOC Count:</span> {viewingRefSet.iocCount}</div>
                  <div><span className="font-medium">Subscribers:</span> {viewingRefSet.subscriberCount}</div>
                  <div><span className="font-medium">Owner:</span> {viewingRefSet.owner}</div>
                  <div><span className="font-medium">Updated:</span> {viewingRefSet.updatedAt && !isNaN(new Date(viewingRefSet.updatedAt).getTime()) ? new Date(viewingRefSet.updatedAt).toLocaleDateString() : "—"}</div>
                </div>
                {(viewingRefSet.tags ?? []).length > 0 && (
                  <div>
                    <p className="text-sm font-medium mb-2">Tags</p>
                    <div className="flex flex-wrap gap-1">
                      {(viewingRefSet.tags ?? []).map((tag) => (
                        <Badge key={tag} variant="secondary" className="text-xs">{tag}</Badge>
                      ))}
                    </div>
                  </div>
                )}
                <div className="flex gap-2 pt-2">
                  <ContentDevOnly>
                    <Button
                      variant="outline"
                      className="flex-1"
                      onClick={() => {
                        setEditingRefSet(viewingRefSet);
                        if (viewingRefSet) setNewRefSet({
                          name: viewingRefSet.name, description: viewingRefSet.description,
                          category: viewingRefSet.category, isPublic: viewingRefSet.isPublic, tags: viewingRefSet.tags,
                        });
                        setShowViewRefSet(false);
                        setShowAddRefSet(true);
                      }}
                    >
                      <Edit className="h-4 w-4 mr-2" />
                      Edit
                    </Button>
                  </ContentDevOnly>
                  <Button variant="outline" onClick={() => setShowViewRefSet(false)}>
                    Close
                  </Button>
                </div>
              </div>
            )}
          </DialogContent>
        </Dialog>

        {/* Add/Edit Reference Set Modal */}
        <Dialog open={showAddRefSet} onOpenChange={setShowAddRefSet}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>
                {editingRefSet ? "Edit Reference Set" : "Create New Reference Set"}
              </DialogTitle>
            </DialogHeader>
            <div className="space-y-4">
              <div>
                <Label htmlFor="refName">Name</Label>
                <Input 
                  id="refName"
                  value={newRefSet.name || editingRefSet?.name || ''}
                  onChange={(e) => setNewRefSet({...newRefSet, name: e.target.value})}
                  placeholder="Reference set name"
                />
              </div>
              
              <div>
                <Label htmlFor="refDescription">Description</Label>
                <Textarea 
                  id="refDescription"
                  value={newRefSet.description || editingRefSet?.description || ''}
                  onChange={(e) => setNewRefSet({...newRefSet, description: e.target.value})}
                  placeholder="Describe the purpose and contents of this reference set"
                  rows={3}
                />
              </div>
              
              <div>
                <Label htmlFor="refCategory">Category</Label>
                <Select 
                  value={newRefSet.category || editingRefSet?.category} 
                  onValueChange={(value) => setNewRefSet({...newRefSet, category: value})}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="General">General</SelectItem>
                    <SelectItem value="Malware">Malware</SelectItem>
                    <SelectItem value="Phishing">Phishing</SelectItem>
                    <SelectItem value="Threat Actor">Threat Actor</SelectItem>
                    <SelectItem value="Campaign">Campaign</SelectItem>
                    <SelectItem value="Infrastructure">Infrastructure</SelectItem>
                    <SelectItem value="Vulnerability">Vulnerability</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              
              <div>
                <Label htmlFor="refTags">Tags (comma-separated)</Label>
                <Input 
                  id="refTags"
                  value={newRefSet.tags?.join(', ') || editingRefSet?.tags?.join(', ') || ''}
                  onChange={(e) => setNewRefSet({...newRefSet, tags: e.target.value.split(',').map(tag => tag.trim()).filter(Boolean)})}
                  placeholder="Tags for categorization and search"
                />
              </div>
              
              <div className="flex items-center space-x-2">
                <Switch
                  id="refPublic"
                  checked={newRefSet.isPublic ?? editingRefSet?.isPublic ?? false}
                  onCheckedChange={(checked) => setNewRefSet({...newRefSet, isPublic: checked})}
                />
                <Label htmlFor="refPublic">Make this reference set public</Label>
              </div>
            </div>
            
            <div className="flex justify-end space-x-2">
              <Button 
                variant="outline" 
                onClick={() => {
                  setShowAddRefSet(false);
                  setEditingRefSet(null);
                  setNewRefSet({ category: "General", isPublic: false, tags: [] });
                }}
              >
                Cancel
              </Button>
              <Button onClick={addRefSet}>
                {editingRefSet ? "Update Reference Set" : "Create Reference Set"}
              </Button>
            </div>
          </DialogContent>
        </Dialog>

        {/* Bulk Import Modal */}
        <Dialog open={showImportModal} onOpenChange={setShowImportModal}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Upload className="h-5 w-5" />
                Bulk Import IOCs
              </DialogTitle>
            </DialogHeader>
            <div className="space-y-4">
              <div className="bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 rounded-lg p-3">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="h-4 w-4 text-blue-600 dark:text-blue-400 mt-0.5 flex-shrink-0" />
                  <div className="text-sm">
                    <p className="font-medium text-blue-800 dark:text-blue-200 mb-1">How to Import IOCs</p>
                    <p className="text-blue-700 dark:text-blue-300">
                      Enter one indicator per line. The system will automatically detect the type:
                    </p>
                    <ul className="mt-2 space-y-1 text-blue-700 dark:text-blue-300 text-xs">
                      <li><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">192.168.1.1</code> - IP Address</li>
                      <li><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">evil.com</code> - Domain</li>
                      <li><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">https://phishing.site/path</code> - URL</li>
                      <li><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">malicious@example.com</code> - Email</li>
                      <li><code className="bg-blue-100 dark:bg-blue-800 px-1 rounded">a1b2c3d4e5f6...</code> - File Hash (MD5/SHA1/SHA256)</li>
                    </ul>
                  </div>
                </div>
              </div>
              
              <div>
                <Label htmlFor="bulkText">IOC Values (one per line)</Label>
                <Textarea 
                  id="bulkText"
                  value={bulkIOCText}
                  onChange={(e) => setBulkIOCText(e.target.value)}
                  placeholder={`Enter IOCs here, one per line:\n\n192.168.1.1\nevil.com\nmalicious@example.com\nhttps://phishing.site\na1b2c3d4e5f67890abcdef1234567890`}
                  rows={10}
                  className="font-mono text-sm"
                  data-testid="textarea-bulk-iocs"
                />
                <p className="text-xs text-muted-foreground mt-1">
                  Tip: You can paste directly from a spreadsheet or text file
                </p>
              </div>
            </div>
            
            <div className="flex justify-end space-x-2">
              <Button variant="outline" onClick={() => setShowImportModal(false)}>
                Cancel
              </Button>
              <Button onClick={processBulkIOCs} disabled={!bulkIOCText.trim() || bulkImporting} data-testid="btn-import-iocs">
                {bulkImporting ? "Importing…" : "Import IOCs"}
              </Button>
            </div>
          </DialogContent>
        </Dialog>

        {/* Add MISP Configuration Modal */}
        <Dialog open={showAddMisp} onOpenChange={setShowAddMisp}>
          <DialogContent className="max-w-2xl" data-testid="dialog-add-misp">
            <DialogHeader>
              <DialogTitle>Configure MISP Connection</DialogTitle>
            </DialogHeader>
            <div className="space-y-4">
              <div>
                <Label htmlFor="mispName">Connection Name *</Label>
                <Input
                  id="mispName"
                  value={newMispConfig.name}
                  onChange={(e) => setNewMispConfig({...newMispConfig, name: e.target.value})}
                  placeholder="e.g., Main MISP Instance"
                  data-testid="input-misp-name"
                />
              </div>
              <div>
                <Label htmlFor="mispUrl">MISP URL *</Label>
                <Input
                  id="mispUrl"
                  value={newMispConfig.url}
                  onChange={(e) => setNewMispConfig({...newMispConfig, url: e.target.value})}
                  placeholder="https://your-misp-instance.com"
                  data-testid="input-misp-url"
                />
              </div>
              <div>
                <Label htmlFor="mispApiKey">API Key *</Label>
                <Input
                  id="mispApiKey"
                  type="password"
                  value={newMispConfig.apiKey}
                  onChange={(e) => setNewMispConfig({...newMispConfig, apiKey: e.target.value})}
                  placeholder="Your MISP API key"
                  data-testid="input-misp-api-key"
                />
              </div>
              <div>
                <Label htmlFor="mispDescription">Description (optional)</Label>
                <Textarea
                  id="mispDescription"
                  value={newMispConfig.description}
                  onChange={(e) => setNewMispConfig({...newMispConfig, description: e.target.value})}
                  placeholder="Description of this MISP instance..."
                  data-testid="textarea-misp-description"
                />
              </div>
              <div className="flex items-center space-x-2">
                <Switch
                  id="mispActive"
                  checked={newMispConfig.isActive}
                  onCheckedChange={(checked) => setNewMispConfig({...newMispConfig, isActive: checked})}
                />
                <Label htmlFor="mispActive">Enable this MISP connection</Label>
              </div>
            </div>
            
            <div className="flex justify-end space-x-2">
              <Button variant="outline" onClick={() => setShowAddMisp(false)}>
                Cancel
              </Button>
              <Button 
                onClick={() => addMispConfig()}
                disabled={createMispMutation.isPending}
                data-testid="button-submit-misp"
              >
                {createMispMutation.isPending ? "Creating..." : "Create Configuration"}
              </Button>
            </div>
          </DialogContent>
        </Dialog>

        {/* MISP Event Browser Dialog */}
        <Dialog open={showMispBrowser} onOpenChange={setShowMispBrowser}>
          <DialogContent className="max-w-6xl max-h-[90vh] overflow-hidden flex flex-col">
            <DialogHeader>
              <DialogTitle>Browse MISP Events - {selectedMispConfig?.name}</DialogTitle>
              <p className="text-sm text-muted-foreground">
                Search and selectively import IOCs from MISP events
              </p>
            </DialogHeader>

            <MispEventBrowser
              mispConfig={selectedMispConfig}
              onClose={() => {
                setShowMispBrowser(false);
                setSelectedMispEvent(null);
                setSelectedAttributes([]);
              }}
              onImportSuccess={() => {
                // The browser already toasted the outcome (which may be a failure).
                queryClient.invalidateQueries({ queryKey: ['/api/iocs'] });
              }}
            />
          </DialogContent>
        </Dialog>
      </main>
    </div>
    </RoleGuard>
  );
}

// MISP Event Browser Component
function MispEventBrowser({ mispConfig, onClose, onImportSuccess }: { 
  mispConfig: any; 
  onClose: () => void;
  onImportSuccess: () => void;
}) {
  const { toast } = useToast();
  const [events, setEvents] = useState<any[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<any>(null);
  const [eventAttributes, setEventAttributes] = useState<any[]>([]);
  // A Set, not an array: selection is checked per rendered row, and
  // `array.includes` per row made selection O(n²) over large events.
  const [selectedAttributes, setSelectedAttributes] = useState<Set<string>>(new Set());
  const [isLoading, setIsLoading] = useState(false);
  const [isImporting, setIsImporting] = useState(false);
  
  // Search filters
  const [searchFilters, setSearchFilters] = useState({
    tags: '',
    threatLevel: '',
    dateFrom: '',
    dateTo: '',
    last: '30d'
  });

  // Fetch MISP events
  const fetchEvents = async () => {
    if (!mispConfig) return;
    
    setIsLoading(true);
    try {
      const response = await apiRequest(`/api/misp-configs/${mispConfig.id}/browse-events`, 'POST', {
        limit: 50,
        tags: searchFilters.tags ? searchFilters.tags.split(',').map((t: string) => t.trim()) : undefined,
        threatLevel: searchFilters.threatLevel ? [searchFilters.threatLevel] : undefined,
        dateFrom: searchFilters.dateFrom,
        dateTo: searchFilters.dateTo,
        last: searchFilters.last,
      });

      const data = await response.json();
      setEvents(data.events || []);
    } catch (error: any) {
      toast({ 
        title: "Failed to fetch MISP events", 
        description: error?.message || 'Operation failed',
        variant: "destructive" 
      });
    } finally {
      setIsLoading(false);
    }
  };

  // Fetch event attributes
  const fetchEventAttributes = async (eventId: string) => {
    if (!mispConfig) return;
    
    setIsLoading(true);
    try {
      const response = await apiRequest(`/api/misp-configs/${mispConfig.id}/events/${eventId}`, "GET");

      const data = await response.json();
      setEventAttributes(data.attributes || []);
    } catch (error: any) {
      toast({ 
        title: "Failed to fetch event attributes", 
        description: error?.message || 'Operation failed',
        variant: "destructive" 
      });
    } finally {
      setIsLoading(false);
    }
  };

  // Import selected attributes
  const importAttributes = async () => {
    if (!selectedEvent || selectedAttributes.size === 0) {
      toast({ 
        title: "No attributes selected", 
        description: "Please select attributes to import",
        variant: "destructive" 
      });
      return;
    }

    setIsImporting(true);
    try {
      const response = await apiRequest(`/api/misp-configs/${mispConfig.id}/import-attributes`, 'POST', {
        eventId: selectedEvent.id,
        attributeIds: Array.from(selectedAttributes),
      });

      const data = await response.json();
      toast(mispOutcome("import", data)); // reads success, partial AND errors[]
      
      onImportSuccess();
      setSelectedAttributes(new Set());
      setSelectedEvent(null);
    } catch (error: any) {
      toast({ 
        title: "Import failed", 
        description: error?.message || 'Operation failed',
        variant: "destructive" 
      });
    } finally {
      setIsImporting(false);
    }
  };

  return (
    <div className="flex flex-col h-full space-y-4">
      {/* Search Filters */}
      <Card>
        <CardContent className="pt-6">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <Label htmlFor="event-tags">Tags (comma-separated)</Label>
              <Input
                id="event-tags"
                placeholder="e.g., malware, apt, ransomware"
                value={searchFilters.tags}
                onChange={(e) => setSearchFilters({...searchFilters, tags: e.target.value})}
                data-testid="input-event-tags"
              />
            </div>
            <div>
              <Label htmlFor="threat-level">Threat Level</Label>
              <Select value={searchFilters.threatLevel} onValueChange={(value) => setSearchFilters({...searchFilters, threatLevel: value})}>
                <SelectTrigger data-testid="select-threat-level">
                  <SelectValue placeholder="All levels" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All levels</SelectItem>
                  <SelectItem value="1">High</SelectItem>
                  <SelectItem value="2">Medium</SelectItem>
                  <SelectItem value="3">Low</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <Label htmlFor="time-range">Time Range</Label>
              <Select value={searchFilters.last} onValueChange={(value) => setSearchFilters({...searchFilters, last: value})}>
                <SelectTrigger data-testid="select-time-range">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="7d">Last 7 days</SelectItem>
                  <SelectItem value="30d">Last 30 days</SelectItem>
                  <SelectItem value="90d">Last 90 days</SelectItem>
                  <SelectItem value="1y">Last year</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="flex justify-end mt-4">
            <Button onClick={fetchEvents} disabled={isLoading} data-testid="button-search-events">
              <Search className="h-4 w-4 mr-2" />
              {isLoading ? "Searching..." : "Search Events"}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Events and Attributes View */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 flex-1 overflow-hidden">
        {/* Events List */}
        <Card className="flex flex-col">
          <CardHeader>
            <CardTitle className="text-lg">MISP Events ({events.length})</CardTitle>
          </CardHeader>
          <CardContent className="flex-1 overflow-y-auto">
            {isLoading ? (
              <div className="text-center py-8">Loading events...</div>
            ) : events.length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                <FileText className="h-12 w-12 mx-auto mb-4 text-muted-foreground" />
                <p>No events found</p>
                <p className="text-sm">Try adjusting your search filters</p>
              </div>
            ) : (
              <div className="space-y-2">
                {events.map((event) => (
                  <Card 
                    key={event.id}
                    className={`cursor-pointer transition-all ${selectedEvent?.id === event.id ? 'ring-2 ring-blue-500' : 'hover:shadow-md'}`}
                    onClick={() => {
                      setSelectedEvent(event);
                      fetchEventAttributes(event.id);
                      setSelectedAttributes(new Set());
                    }}
                    data-testid={`card-event-${event.id}`}
                  >
                    <CardContent className="p-4">
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                          <h4 className="font-medium text-sm mb-1" data-testid={`text-event-info-${event.id}`}>
                            {event.info}
                          </h4>
                          <div className="flex items-center gap-2 text-xs text-muted-foreground">
                            <span>ID: {event.id}</span>
                            <span>•</span>
                            <span>{event.attribute_count} attributes</span>
                          </div>
                          {event.Tag && event.Tag.length > 0 && (
                            <div className="flex flex-wrap gap-1 mt-2">
                              {event.Tag.slice(0, 3).map((tag: any) => (
                                <Badge key={tag.name ?? tag.id} variant="secondary" className="text-xs">
                                  {tag.name}
                                </Badge>
                              ))}
                              {event.Tag.length > 3 && (
                                <Badge variant="outline" className="text-xs">
                                  +{event.Tag.length - 3}
                                </Badge>
                              )}
                            </div>
                          )}
                        </div>
                        {selectedEvent?.id === event.id && (
                          <CheckCircle className="h-5 w-5 text-blue-500 flex-shrink-0" />
                        )}
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Event Attributes */}
        <Card className="flex flex-col">
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle className="text-lg">
                Attributes {selectedEvent && `(${eventAttributes.length})`}
              </CardTitle>
              {selectedAttributes.size > 0 && (
                <Badge variant="default">
                  {selectedAttributes.size} selected
                </Badge>
              )}
            </div>
          </CardHeader>
          <CardContent className="flex-1 overflow-y-auto">
            {!selectedEvent ? (
              <div className="text-center py-8 text-muted-foreground">
                <AlertCircle className="h-12 w-12 mx-auto mb-4 text-muted-foreground" />
                <p>Select an event to view attributes</p>
              </div>
            ) : isLoading ? (
              <div className="text-center py-8">Loading attributes...</div>
            ) : eventAttributes.length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                <p>No attributes found for this event</p>
              </div>
            ) : (
              <div className="space-y-2">
                <div className="flex items-center gap-2 mb-4">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      if (selectedAttributes.size === eventAttributes.length) {
                        setSelectedAttributes(new Set());
                      } else {
                        setSelectedAttributes(new Set(eventAttributes.map(attr => attr.id)));
                      }
                    }}
                    data-testid="button-select-all"
                  >
                    {selectedAttributes.size === eventAttributes.length ? 'Deselect All' : 'Select All'}
                  </Button>
                </div>
                {/* Cap the rendered list: MISP fetches ALL attributes of an event
                    (feed events routinely carry tens of thousands), and mounting a
                    Card per attribute killed the tab. Select All still selects
                    every attribute — only the DOM is capped. */}
                {eventAttributes.length > MAX_RENDERED_ATTRIBUTES && (
                  <p className="text-xs text-muted-foreground">
                    Showing {MAX_RENDERED_ATTRIBUTES} of {eventAttributes.length} attributes — use Select All to import everything.
                  </p>
                )}
                {eventAttributes.slice(0, MAX_RENDERED_ATTRIBUTES).map((attr) => (
                  <Card
                    key={attr.id}
                    className={`cursor-pointer transition-all ${selectedAttributes.has(attr.id) ? 'ring-2 ring-green-500' : 'hover:shadow-sm'}`}
                    onClick={() => {
                      setSelectedAttributes(prev => {
                        const next = new Set(prev);
                        if (next.has(attr.id)) next.delete(attr.id);
                        else next.add(attr.id);
                        return next;
                      });
                    }}
                    data-testid={`card-attribute-${attr.id}`}
                  >
                    <CardContent className="p-3">
                      <div className="flex items-start gap-3">
                        <div className="flex-shrink-0 mt-0.5">
                          {selectedAttributes.has(attr.id) ? (
                            <CheckCircle className="h-4 w-4 text-green-500" />
                          ) : (
                            <Circle className="h-4 w-4 text-muted-foreground" />
                          )}
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-2 mb-1">
                            <Badge variant="outline" className="text-xs">{attr.type}</Badge>
                            {attr.category && (
                              <Badge variant="secondary" className="text-xs">{attr.category}</Badge>
                            )}
                            {attr.to_ids && (
                              <Badge variant="default" className="text-xs">IDS</Badge>
                            )}
                          </div>
                          <p className="text-sm font-mono break-all" data-testid={`text-attribute-value-${attr.id}`}>
                            {attr.value}
                          </p>
                          {attr.comment && (
                            <p className="text-xs text-muted-foreground mt-1">{attr.comment}</p>
                          )}
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Action Buttons */}
      <div className="flex justify-between items-center pt-4 border-t">
        <div className="text-sm text-muted-foreground">
          {selectedAttributes.size > 0 && (
            <span>{selectedAttributes.size} attribute(s) selected for import</span>
          )}
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={onClose} data-testid="button-close-browser">
            Close
          </Button>
          <Button
            onClick={importAttributes}
            disabled={selectedAttributes.size === 0 || isImporting}
            data-testid="button-import-selected"
          >
            <Download className="h-4 w-4 mr-2" />
            {isImporting ? "Importing..." : `Import Selected (${selectedAttributes.size})`}
          </Button>
        </div>
      </div>
    </div>
  );
}