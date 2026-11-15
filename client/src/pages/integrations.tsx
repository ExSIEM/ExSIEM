import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { 
  Plus,
  Search,
  Plug,
  Trash2,
  Edit,
  RefreshCw,
  Loader2,
  CheckCircle,
  XCircle,
  TestTube,
  MessageSquare,
  Ticket,
  Shield,
  Bell,
  Cloud,
  Zap,
  AlertTriangle
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { RoleGuard } from "@/components/RoleGuard";
import { formatDateTime } from "@/lib/clock";

interface Integration {
  id: string;
  name: string;
  provider: string;
  connectorType: string;
  config: any;
  isEnabled: boolean;
  status: string;
  lastSyncAt?: string;
  errorCount: number;
  lastError?: string;
  tenantId: string;
  createdBy?: string;
  createdAt: string;
  updatedAt?: string;
}

interface Provider {
  id: string;
  name: string;
  category: string;
  description: string;
  requiredFields: string[];
  optionalFields: string[];
  capabilities: string[];
  webhookSupport: boolean;
}

const statusColors: Record<string, string> = {
  active: "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200",
  configuring: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200",
  paused: "bg-muted text-muted-foreground",
  error: "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200"
};

const categoryIcons: Record<string, any> = {
  ticketing: Ticket,
  notification: Bell,
  threat_intel: Shield,
  siem: Cloud,
  cloud: Cloud
};

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function Integrations({ embedded = false }: { embedded?: boolean } = {}) {
  const [searchQuery, setSearchQuery] = useState("");
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [isProviderSelectOpen, setIsProviderSelectOpen] = useState(false);
  const [isEditOpen, setIsEditOpen] = useState(false);
  const [editingIntegration, setEditingIntegration] = useState<Integration | null>(null);
  const [selectedIntegration, setSelectedIntegration] = useState<Integration | null>(null);
  const [selectedProvider, setSelectedProvider] = useState<Provider | null>(null);
  const [formData, setFormData] = useState({
    name: "",
    provider: "",
    connectorType: "notification",
    config: {} as Record<string, string>,
    isEnabled: true
  });
  const [editFormData, setEditFormData] = useState({
    name: "",
    connectorType: "notification",
    config: {} as Record<string, string>,
    isEnabled: true
  });
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: integrations = [], isLoading, isError: integrationsError } = useQuery<Integration[]>({
    queryKey: ['/api/siem/integrations'],
  });

  // Counted server-side — the list caps at 1000, so these tiles topped out there.
  const { data: integrationStats } = useQuery<{ total: number; active: number }>({
    queryKey: ['/api/siem/integrations/stats'],
  });

  const { data: providers = [], isError: providersError } = useQuery<Provider[]>({
    queryKey: ['/api/siem/integration-providers'],
  });

  const createMutation = useMutation({
    mutationFn: async (data: any) => {
      return apiJson('/api/siem/integrations/from-provider', 'POST', data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/integrations'] });
      // A distinct query key (['/api/siem/integrations/stats']) feeds the
      // Total/Active tiles — the /integrations invalidation above does not
      // cover it (TanStack Query matches by key-array equality, not URL
      // prefix), so each mutation that changes the connector set or its
      // status needs its own call.
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/integrations/stats'] });
      toast({ title: "Integration created", description: "Integration has been configured." });
      setIsCreateOpen(false);
      setSelectedProvider(null);
      resetForm();
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to create integration.", variant: "destructive" });
    }
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/siem/integrations/${id}`, 'DELETE');
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/integrations'] });
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/integrations/stats'] });
      toast({ title: "Integration deleted", description: "Integration has been removed." });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to delete integration.", variant: "destructive" });
    }
  });

  const testMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/siem/integrations/${id}/test`, 'POST');
    },
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/integrations'] });
      // A successful test is the ONLY configuring→active promotion
      // (server/routes/productionSiem.ts), so it is precisely the action
      // that should move the Active tile — on a distinct query key.
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/integrations/stats'] });
      // The route distinguishes "contacted the vendor and it answered" (verified)
      // from "configuration accepted, nothing was contacted"; say which one happened.
      toast(data?.verified === false
        ? { title: "Configuration accepted — not verified", description: data?.message ?? "This transport has no endpoint to probe, so nothing was contacted." }
        : { title: "Test successful", description: data?.message ?? "Integration connection verified." });
    },
    onError: (err: any) => {
      toast({ title: "Test failed", description: err?.message || "Could not connect to the service.", variant: "destructive" });
    }
  });

  const updateMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: any }) => {
      return apiJson(`/api/siem/integrations/${id}`, 'PATCH', data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/integrations'] });
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/integrations/stats'] });
      toast({ title: "Integration updated", description: "Changes have been saved." });
      setIsEditOpen(false);
      setEditingIntegration(null);
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to update integration.", variant: "destructive" });
    }
  });

  const openEdit = (integration: Integration) => {
    setEditingIntegration(integration);
    setEditFormData({
      name: integration.name,
      connectorType: integration.connectorType,
      config: {},
      isEnabled: integration.isEnabled,
    });
    setIsEditOpen(true);
  };

  const resetForm = () => {
    setFormData({
      name: "",
      provider: "",
      connectorType: "notification",
      config: {},
      isEnabled: true
    });
  };

  const selectProvider = (provider: Provider) => {
    setSelectedProvider(provider);
    setFormData({
      name: provider.name,
      provider: provider.id,
      connectorType: "notification",
      config: {},
      isEnabled: true
    });
    setIsProviderSelectOpen(false);
    setIsCreateOpen(true);
  };

  const safeIntegrations = Array.isArray(integrations) ? integrations : [];
  const safeProviders = Array.isArray(providers) ? providers : [];
  
  const filteredIntegrations = safeIntegrations.filter((i: Integration) => {
    return (i?.name || '').toLowerCase().includes(searchQuery.toLowerCase()) ||
           (i?.provider || '').toLowerCase().includes(searchQuery.toLowerCase());
  });

  const activeIntegrations = safeIntegrations.filter((i: Integration) => i?.status === 'active').length;

  const groupedProviders = safeProviders.reduce((acc: Record<string, Provider[]>, provider: Provider) => {
    const category = provider.category || 'other';
    if (!acc[category]) acc[category] = [];
    acc[category].push(provider);
    return acc;
  }, {});

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div>
      {!embedded && <SIEMNavigation title="Integrations" />}
      
      <PageContainer wide>
          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="text-2xl font-semibold text-foreground" data-testid="page-title">
                Integrations
              </h1>
              <p className="text-sm text-muted-foreground">
                Connect to ticketing, notification, and threat intelligence services
              </p>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" onClick={() => queryClient.invalidateQueries({ queryKey: ['/api/siem/integrations'] })}>
                <RefreshCw className="h-4 w-4 mr-2" />
                Refresh
              </Button>
              <Button onClick={() => setIsProviderSelectOpen(true)} data-testid="btn-add-integration">
                <Plus className="h-4 w-4 mr-2" />
                Add Integration
              </Button>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-4 mb-6">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Total Integrations</p>
                    <p className="text-3xl font-bold text-blue-600">{integrationStats?.total ?? "—"}</p>
                  </div>
                  <Plug className="h-8 w-8 text-blue-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Active</p>
                    <p className="text-3xl font-bold text-green-600">{integrationStats?.active ?? "—"}</p>
                  </div>
                  <CheckCircle className="h-8 w-8 text-green-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Available Providers</p>
                    <p className="text-3xl font-bold text-purple-600" data-testid="stat-providers">{providersError ? "—" : safeProviders.length}</p>
                    {providersError && <p className="text-xs text-red-600 dark:text-red-400">Unavailable</p>}
                  </div>
                  <Zap className="h-8 w-8 text-purple-500" />
                </div>
              </CardContent>
            </Card>
          </div>

          <Card className="mb-6">
            <CardContent className="pt-6">
              <div className="relative">
                <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search integrations..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="pl-10"
                  data-testid="input-search"
                />
              </div>
            </CardContent>
          </Card>

          <Card data-testid="card-integrations-list">
            <CardHeader>
              <CardTitle>Configured Integrations ({filteredIntegrations.length})</CardTitle>
              <CardDescription>External services connected to your SIEM</CardDescription>
            </CardHeader>
            <CardContent>
              {integrationsError ? (
                <div className="text-center py-8 text-red-500">
                  <p>Failed to load integrations. Please refresh the page.</p>
                </div>
              ) : isLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
                </div>
              ) : filteredIntegrations.length === 0 ? (
                <div className="text-center py-12 text-muted-foreground">
                  <Plug className="h-12 w-12 mx-auto mb-4 text-muted-foreground" />
                  <p>No integrations configured</p>
                  <Button className="mt-4" onClick={() => setIsProviderSelectOpen(true)}>
                    <Plus className="h-4 w-4 mr-2" />
                    Add First Integration
                  </Button>
                </div>
              ) : (
                <div className="space-y-3">
                  {filteredIntegrations.map((integration: Integration) => {
                    const provider = providers.find((p: Provider) => p.id === integration.provider);
                    const CategoryIcon = categoryIcons[provider?.category || ''] || Plug;
                    return (
                      <div
                        key={integration.id}
                        className="border rounded-lg p-4 hover:bg-muted/50 transition-colors"
                        data-testid={`integration-row-${integration.id}`}
                      >
                        <div className="flex items-start justify-between">
                          <div className="flex items-start gap-4 flex-1">
                            <div className="p-2 bg-muted rounded-lg">
                              <CategoryIcon className="h-6 w-6 text-muted-foreground" />
                            </div>
                            <div className="flex-1">
                              <div className="flex items-center gap-2 mb-1">
                                <span className="font-medium text-foreground">{integration.name}</span>
                                <Badge className={statusColors[integration.status]}>{integration.status}</Badge>
                                <Badge variant="outline">{integration.provider}</Badge>
                              </div>
                              {provider && (
                                <p className="text-sm text-muted-foreground mb-2">{provider.description}</p>
                              )}
                              <div className="flex items-center gap-4 text-xs text-muted-foreground">
                                <span>Type: {integration.connectorType}</span>
                                {integration.lastSyncAt && !isNaN(new Date(integration.lastSyncAt).getTime()) && (
                                  <span>Last sync: {formatDateTime(integration.lastSyncAt)}</span>
                                )}
                                {integration.errorCount > 0 && (
                                  <span className="text-red-500">Errors: {integration.errorCount}</span>
                                )}
                              </div>
                              {integration.lastError && (
                                <p className="text-xs text-red-500 mt-1">{integration.lastError}</p>
                              )}
                            </div>
                          </div>
                          <div className="flex items-center gap-2">
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => testMutation.mutate(integration.id)}
                              disabled={testMutation.isPending && testMutation.variables === integration.id}
                              data-testid={`btn-test-${integration.id}`}
                            >
                              <TestTube className="h-4 w-4 mr-1" />
                              Test
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => openEdit(integration)}
                              data-testid={`btn-edit-${integration.id}`}
                            >
                              <Edit className="h-4 w-4 mr-1" />
                              Edit
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="text-red-500 hover:text-red-700"
                              onClick={() => {
                                if (confirm('Are you sure you want to delete this integration?')) {
                                  deleteMutation.mutate(integration.id);
                                }
                              }}
                              aria-label={`Delete integration ${integration.id}`}
                              data-testid={`btn-delete-${integration.id}`}
                             disabled={deleteMutation.isPending && deleteMutation.variables === integration.id}>
                              <Trash2 className="h-4 w-4" />
                            </Button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>
        </PageContainer>

      <Dialog open={isProviderSelectOpen} onOpenChange={setIsProviderSelectOpen}>
        <DialogContent className="max-w-3xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>Select Integration Provider</DialogTitle>
          </DialogHeader>
          {providersError && (
            <div className="flex items-center gap-2 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-300" data-testid="providers-error">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>Failed to load available providers. Refresh and try again.</span>
            </div>
          )}
          <Tabs defaultValue="ticketing">
            <TabsList className="grid w-full grid-cols-5">
              <TabsTrigger value="ticketing">Ticketing</TabsTrigger>
              <TabsTrigger value="notification">Notifications</TabsTrigger>
              <TabsTrigger value="threat_intel">Threat Intel</TabsTrigger>
              <TabsTrigger value="siem">SIEM</TabsTrigger>
              <TabsTrigger value="cloud">Cloud</TabsTrigger>
            </TabsList>
            {Object.entries(groupedProviders).map(([category, categoryProviders]) => (
              <TabsContent key={category} value={category} className="mt-4">
                <div className="grid grid-cols-2 gap-4">
                  {categoryProviders.map((provider: Provider) => {
                    const Icon = categoryIcons[category] || Plug;
                    return (
                      <Card
                        key={provider.id}
                        className="cursor-pointer hover:border-primary transition-colors"
                        onClick={() => selectProvider(provider)}
                        data-testid={`provider-card-${provider.id}`}
                      >
                        <CardContent className="pt-4">
                          <div className="flex items-start gap-3">
                            <div className="p-2 bg-muted rounded-lg">
                              <Icon className="h-5 w-5" />
                            </div>
                            <div>
                              <h4 className="font-medium">{provider.name}</h4>
                              <p className="text-sm text-muted-foreground">{provider.description}</p>
                              <div className="flex flex-wrap gap-1 mt-2">
                                {provider.capabilities.slice(0, 3).map((cap: string) => (
                                  <Badge key={cap} variant="secondary" className="text-xs">
                                    {cap.replace('_', ' ')}
                                  </Badge>
                                ))}
                              </div>
                            </div>
                          </div>
                        </CardContent>
                      </Card>
                    );
                  })}
                </div>
              </TabsContent>
            ))}
          </Tabs>
        </DialogContent>
      </Dialog>

      <Dialog open={isCreateOpen} onOpenChange={(open) => {
        if (!open) {
          setIsCreateOpen(false);
          setSelectedProvider(null);
          resetForm();
        }
      }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>Configure {selectedProvider?.name || 'Integration'}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <Label htmlFor="name">Integration Name</Label>
              <Input
                id="name"
                value={formData.name}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                placeholder="e.g., Production Jira"
                data-testid="input-integration-name"
              />
            </div>
            <div>
              <Label htmlFor="connectorType">Connector Type</Label>
              <Select value={formData.connectorType} onValueChange={(v) => setFormData({ ...formData, connectorType: v })}>
                <SelectTrigger data-testid="select-connector-type">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {/* Must match the server connectorType enum (productionSiem.ts) —
                      source/destination/bidirectional were never valid, so editing
                      Connector Type 400'd and the stored value rendered blank. */}
                  <SelectItem value="notification">Notification</SelectItem>
                  <SelectItem value="ticketing">Ticketing</SelectItem>
                  <SelectItem value="threat_intel">Threat Intelligence</SelectItem>
                  <SelectItem value="siem_export">SIEM Export</SelectItem>
                  <SelectItem value="soar">SOAR</SelectItem>
                  <SelectItem value="email">Email</SelectItem>
                  <SelectItem value="sms">SMS</SelectItem>
                  <SelectItem value="chat">Chat</SelectItem>
                </SelectContent>
              </Select>
            </div>
            {selectedProvider?.requiredFields.map((field: string) => (
              <div key={field}>
                <Label htmlFor={field}>{field.replace(/([A-Z])/g, ' $1').replace(/^./, str => str.toUpperCase())}</Label>
                <Input
                  id={field}
                  type={
                    field.toLowerCase().includes('apikey') ||
                    field.toLowerCase().includes('secret') ||
                    field.toLowerCase().includes('token') ||
                    field.toLowerCase().includes('password') ||
                    (field.toLowerCase().includes('key') && !field.toLowerCase().includes('project'))
                      ? 'password' : 'text'
                  }
                  value={formData.config[field] || ''}
                  onChange={(e) => setFormData({ 
                    ...formData, 
                    config: { ...formData.config, [field]: e.target.value }
                  })}
                  placeholder={`Enter ${field}`}
                  data-testid={`input-${field}`}
                />
              </div>
            ))}
            {/* Optional fields — e.g. the Jira/ServiceNow webhookToken, pollTickets and
                statusMap that drive two-way ticket status sync. */}
            {selectedProvider?.optionalFields?.map((field: string) => (
              <div key={field}>
                <Label htmlFor={field}>{field.replace(/([A-Z])/g, ' $1').replace(/^./, str => str.toUpperCase())} (optional)</Label>
                <Input
                  id={field}
                  type={
                    field.toLowerCase().includes('apikey') ||
                    field.toLowerCase().includes('secret') ||
                    field.toLowerCase().includes('token') ||
                    field.toLowerCase().includes('password') ||
                    (field.toLowerCase().includes('key') && !field.toLowerCase().includes('project'))
                      ? 'password' : 'text'
                  }
                  value={formData.config[field] || ''}
                  onChange={(e) => setFormData({
                    ...formData,
                    config: { ...formData.config, [field]: e.target.value }
                  })}
                  placeholder={`Enter ${field} (optional)`}
                  data-testid={`input-${field}`}
                />
              </div>
            ))}
            <div className="flex items-center gap-2">
              <Switch
                checked={formData.isEnabled}
                onCheckedChange={(checked) => setFormData({ ...formData, isEnabled: checked })}
                data-testid="switch-enabled"
              />
              <Label>Enable Integration</Label>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => {
              setIsCreateOpen(false);
              setSelectedProvider(null);
              resetForm();
            }}>
              Cancel
            </Button>
            <Button
              onClick={() => createMutation.mutate(formData)}
              disabled={createMutation.isPending || !formData.name}
              data-testid="btn-save-integration"
            >
              {createMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              Create Integration
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={isEditOpen} onOpenChange={(open) => {
        if (!open) { setIsEditOpen(false); setEditingIntegration(null); }
      }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>Edit {editingIntegration?.name || 'Integration'}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <Label htmlFor="edit-name">Integration Name</Label>
              <Input
                id="edit-name"
                value={editFormData.name}
                onChange={(e) => setEditFormData({ ...editFormData, name: e.target.value })}
                placeholder="Integration name"
                data-testid="input-edit-name"
              />
            </div>
            <div>
              <Label htmlFor="edit-connector-type">Connector Type</Label>
              <Select value={editFormData.connectorType} onValueChange={(v) => setEditFormData({ ...editFormData, connectorType: v })}>
                <SelectTrigger data-testid="select-edit-connector-type">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {/* Must match the server connectorType enum (productionSiem.ts) —
                      source/destination/bidirectional were never valid, so editing
                      Connector Type 400'd and the stored value rendered blank. */}
                  <SelectItem value="notification">Notification</SelectItem>
                  <SelectItem value="ticketing">Ticketing</SelectItem>
                  <SelectItem value="threat_intel">Threat Intelligence</SelectItem>
                  <SelectItem value="siem_export">SIEM Export</SelectItem>
                  <SelectItem value="soar">SOAR</SelectItem>
                  <SelectItem value="email">Email</SelectItem>
                  <SelectItem value="sms">SMS</SelectItem>
                  <SelectItem value="chat">Chat</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="rounded-md border border-yellow-200 bg-yellow-50 dark:bg-yellow-900/20 dark:border-yellow-800 p-3">
              <p className="text-sm text-yellow-800 dark:text-yellow-200">
                To update credentials, enter new values below. Leave fields blank to keep existing credentials.
              </p>
            </div>
            {editingIntegration && safeProviders.find((p: Provider) => p.id === editingIntegration.provider)?.requiredFields.map((field: string) => (
              <div key={field}>
                <Label htmlFor={`edit-${field}`}>{field.replace(/([A-Z])/g, ' $1').replace(/^./, s => s.toUpperCase())}</Label>
                <Input
                  id={`edit-${field}`}
                  type={
                    field.toLowerCase().includes('apikey') || field.toLowerCase().includes('secret') ||
                    field.toLowerCase().includes('token') || field.toLowerCase().includes('password') ||
                    (field.toLowerCase().includes('key') && !field.toLowerCase().includes('project'))
                      ? 'password' : 'text'
                  }
                  value={editFormData.config[field] || ''}
                  onChange={(e) => setEditFormData({
                    ...editFormData,
                    config: { ...editFormData.config, [field]: e.target.value }
                  })}
                  placeholder={`New ${field} (leave blank to keep current)`}
                  data-testid={`input-edit-${field}`}
                />
              </div>
            ))}
            {editingIntegration && safeProviders.find((p: Provider) => p.id === editingIntegration.provider)?.optionalFields?.map((field: string) => (
              <div key={field}>
                <Label htmlFor={`edit-${field}`}>{field.replace(/([A-Z])/g, ' $1').replace(/^./, s => s.toUpperCase())} (optional)</Label>
                <Input
                  id={`edit-${field}`}
                  type={
                    field.toLowerCase().includes('apikey') || field.toLowerCase().includes('secret') ||
                    field.toLowerCase().includes('token') || field.toLowerCase().includes('password') ||
                    (field.toLowerCase().includes('key') && !field.toLowerCase().includes('project'))
                      ? 'password' : 'text'
                  }
                  value={editFormData.config[field] || ''}
                  onChange={(e) => setEditFormData({
                    ...editFormData,
                    config: { ...editFormData.config, [field]: e.target.value }
                  })}
                  placeholder={`New ${field} (leave blank to keep current)`}
                  data-testid={`input-edit-${field}`}
                />
              </div>
            ))}
            <div className="flex items-center gap-2">
              <Switch
                checked={editFormData.isEnabled}
                onCheckedChange={(checked) => setEditFormData({ ...editFormData, isEnabled: checked })}
                data-testid="switch-edit-enabled"
              />
              <Label>Enable Integration</Label>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => { setIsEditOpen(false); setEditingIntegration(null); }}>
              Cancel
            </Button>
            <Button
              onClick={() => editingIntegration && updateMutation.mutate({
                id: editingIntegration.id,
                data: {
                  ...editFormData,
                  config: Object.fromEntries(
                    Object.entries(editFormData.config).filter(([, v]) => v !== '')
                  )
                }
              })}
              disabled={updateMutation.isPending || !editFormData.name}
              data-testid="btn-save-edit"
            >
              {updateMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              Save Changes
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
    </RoleGuard>
  );
}
