import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import {
  Plus,
  Clock,
  AlertTriangle,
  Timer,
  Trash2,
  Edit,
  RefreshCw,
  Loader2,
  CheckCircle,
  Target
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";

interface SLAConfig {
  id: string;
  name: string;
  description?: string;
  isDefault: boolean;
  criticalResponseMinutes: number;
  highResponseMinutes: number;
  mediumResponseMinutes: number;
  lowResponseMinutes: number;
  criticalResolutionMinutes: number;
  highResolutionMinutes: number;
  mediumResolutionMinutes: number;
  lowResolutionMinutes: number;
  businessHoursOnly: boolean;
  businessHoursStart: string;
  businessHoursEnd: string;
  timezone: string;
  tenantId: string;
  createdAt: string;
  updatedAt?: string;
}

interface SLAMetrics {
  // Matches the /api/siem/sla-metrics response shape.
  period?: { days: number; startDate: string };
  overall?: {
    totalResolved: number;
    slaCompliance: { acknowledge: number; resolve: number };
  };
  breached: number;
  bySeverity?: Record<string, { total: number; ackCompliance: number; resolveCompliance: number }>;
}

const defaultForm = {
  name: "",
  description: "",
  criticalResponseMinutes: 15,
  highResponseMinutes: 60,
  mediumResponseMinutes: 240,
  lowResponseMinutes: 480,
  criticalResolutionMinutes: 240,
  highResolutionMinutes: 480,
  mediumResolutionMinutes: 1440,
  lowResolutionMinutes: 2880,
  businessHoursOnly: true,
  isDefault: false,
};

const severities = [
  { key: "critical" as const, label: "Critical", color: "bg-red-500 text-zinc-50" },
  { key: "high" as const, label: "High", color: "bg-orange-500 text-zinc-50" },
  { key: "medium" as const, label: "Medium", color: "bg-yellow-500 text-black" },
  { key: "low" as const, label: "Low", color: "bg-blue-500 text-zinc-50" },
];

function formatTime(minutes: number) {
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  const mins = minutes % 60;
  return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function SLAConfiguration({ embedded = false }: { embedded?: boolean } = {}) {
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [selectedConfig, setSelectedConfig] = useState<SLAConfig | null>(null);
  const [formData, setFormData] = useState(defaultForm);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: configs = [], isLoading, isError: configsError } = useQuery<SLAConfig[]>({
    queryKey: ['/api/siem/sla-configs'],
  });

  const { data: metrics, isError: metricsError } = useQuery<SLAMetrics>({
    queryKey: ['/api/siem/sla-metrics'],
  });

  const createMutation = useMutation({
    // PATCH the existing policy when editing; POST a new one otherwise. Without
    // the PATCH branch, "Update Policy" created a duplicate instead of saving.
    mutationFn: async (data: typeof defaultForm) => {
      return selectedConfig
        ? apiJson(`/api/siem/sla-configs/${selectedConfig.id}`, 'PATCH', data)
        : apiJson('/api/siem/sla-configs', 'POST', data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/sla-configs'] });
      // The compliance metrics are computed FROM these configs and read their own key.
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/sla-metrics'] });
      toast({ title: "SLA saved", description: "SLA configuration has been saved." });
      setIsCreateOpen(false);
      setSelectedConfig(null);
      setFormData(defaultForm);
    },
    onError: (e: any) => {
      toast({ title: "Error", description: e?.message || "Failed to save SLA config.", variant: "destructive" });
    }
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/siem/sla-configs/${id}`, 'DELETE');
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/sla-configs'] });
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/sla-metrics'] });
      toast({ title: "SLA deleted", description: "SLA configuration has been removed." });
    },
    onError: (e: any) => {
      toast({ title: "Error", description: e?.message || "Failed to delete SLA config.", variant: "destructive" });
    }
  });

  // Early return MUST come after every hook (both useQuery AND both useMutation),
  // or an errored render calls fewer hooks than a successful one → React throws
  // "Rendered fewer hooks than expected" instead of showing this message.
  if (configsError || metricsError) return (
    <div className="p-6">
      <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
        Failed to load SLA data. Please refresh the page.
      </div>
    </div>
  );

  function openEdit(config: SLAConfig) {
    setSelectedConfig(config);
    setFormData({
      name: config.name,
      description: config.description ?? "",
      criticalResponseMinutes: config.criticalResponseMinutes,
      highResponseMinutes: config.highResponseMinutes,
      mediumResponseMinutes: config.mediumResponseMinutes,
      lowResponseMinutes: config.lowResponseMinutes,
      criticalResolutionMinutes: config.criticalResolutionMinutes,
      highResolutionMinutes: config.highResolutionMinutes,
      mediumResolutionMinutes: config.mediumResolutionMinutes,
      lowResolutionMinutes: config.lowResolutionMinutes,
      businessHoursOnly: config.businessHoursOnly,
      isDefault: config.isDefault,
    });
    setIsCreateOpen(true);
  }

  function setNum(field: string, val: string, fallback: number) {
    setFormData(prev => ({ ...prev, [field]: parseInt(val) || fallback }));
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div>
      {!embedded && <SIEMNavigation title="SLA Configuration" />}

      <PageContainer wide>
        <div className="flex items-center justify-between mb-6">
          <div>
            <h1 className="text-2xl font-semibold text-foreground" data-testid="page-title">
              SLA Configuration
            </h1>
            <p className="text-sm text-muted-foreground">
              Set response and resolution time targets by severity
            </p>
          </div>
          <div className="flex gap-2">
            <Button variant="outline" onClick={() => { void queryClient.invalidateQueries({ queryKey: ['/api/siem/sla-configs'] }); void queryClient.invalidateQueries({ queryKey: ['/api/siem/sla-metrics'] }); }}>
              <RefreshCw className="h-4 w-4 mr-2" />
              Refresh
            </Button>
            <Button onClick={() => { setSelectedConfig(null); setFormData(defaultForm); setIsCreateOpen(true); }} data-testid="btn-create-sla">
              <Plus className="h-4 w-4 mr-2" />
              Add SLA Policy
            </Button>
          </div>
        </div>

        <div className="grid grid-cols-4 gap-4 mb-6">
          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-medium text-muted-foreground">SLA Policies</p>
                  <p className="text-3xl font-bold text-blue-600">{configs.length}</p>
                </div>
                <Clock className="h-8 w-8 text-blue-500" />
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-medium text-muted-foreground">Ack Compliance</p>
                  <p className="text-3xl font-bold text-green-600">
                    {(metrics?.overall?.slaCompliance?.acknowledge ?? 0)}%
                  </p>
                </div>
                <CheckCircle className="h-8 w-8 text-green-500" />
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-medium text-muted-foreground">Resolve Compliance</p>
                  <p className="text-3xl font-bold text-purple-600">
                    {(metrics?.overall?.slaCompliance?.resolve ?? 0)}%
                  </p>
                </div>
                <Target className="h-8 w-8 text-purple-500" />
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="pt-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm font-medium text-muted-foreground">SLA Breaches</p>
                  <p className="text-3xl font-bold text-red-600">{metrics?.breached || 0}</p>
                </div>
                <AlertTriangle className="h-8 w-8 text-red-500" />
              </div>
            </CardContent>
          </Card>
        </div>

        <Card data-testid="card-sla-list">
          <CardHeader>
            <CardTitle>SLA Policies ({configs.length})</CardTitle>
            <CardDescription>Response and resolution time targets by severity level</CardDescription>
          </CardHeader>
          <CardContent>
            {isLoading ? (
              <div className="flex items-center justify-center py-12">
                <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
              </div>
            ) : configs.length === 0 ? (
              <div className="text-center py-12 text-muted-foreground">
                <Clock className="h-12 w-12 mx-auto mb-4 text-muted-foreground" />
                <p>No SLA policies defined</p>
                <Button className="mt-4" onClick={() => { setSelectedConfig(null); setFormData(defaultForm); setIsCreateOpen(true); }}>
                  <Plus className="h-4 w-4 mr-2" />
                  Create First SLA Policy
                </Button>
              </div>
            ) : (
              <div className="space-y-4">
                {configs.map((config: SLAConfig) => (
                  <div
                    key={config.id}
                    className="border rounded-lg p-4 hover:bg-muted/50 transition-colors"
                    data-testid={`sla-row-${config.id}`}
                  >
                    <div className="flex items-start justify-between mb-3">
                      <div>
                        <span className="font-medium text-foreground">{config.name}</span>
                        {config.isDefault && <Badge variant="secondary" className="ml-2">Default</Badge>}
                        {config.description && (
                          <p className="text-sm text-muted-foreground mt-0.5">{config.description}</p>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => openEdit(config)}
                          data-testid={`btn-edit-${config.id}`}
                          aria-label={`Edit ${config.name || 'SLA policy'}`}
                        >
                          <Edit className="h-4 w-4" />
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          className="text-red-500 hover:text-red-700"
                          onClick={() => {
                            if (confirm('Delete this SLA policy?')) {
                              deleteMutation.mutate(config.id);
                            }
                          }}
                          data-testid={`btn-delete-${config.id}`}
                          aria-label={`Delete ${config.name || 'SLA policy'}`}
                         disabled={deleteMutation.isPending}>
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </div>
                    </div>
                    <div className="grid grid-cols-4 gap-3 text-sm">
                      {severities.map(({ key, label, color }) => (
                        <div key={key} className="border rounded p-2">
                          <Badge className={`${color} mb-2 text-xs`}>{label}</Badge>
                          <div className="flex items-center gap-1 text-foreground/80">
                            <Timer className="h-3 w-3 text-yellow-500 flex-shrink-0" />
                            <span>Resp: </span>
                            <span className="font-medium">{formatTime(config[`${key}ResponseMinutes` as keyof SLAConfig] as number)}</span>
                          </div>
                          <div className="flex items-center gap-1 text-foreground/80 mt-1">
                            <CheckCircle className="h-3 w-3 text-green-500 flex-shrink-0" />
                            <span>Res: </span>
                            <span className="font-medium">{formatTime(config[`${key}ResolutionMinutes` as keyof SLAConfig] as number)}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                    <div className="mt-2 text-xs text-muted-foreground">
                      Business hours: {config.businessHoursOnly ? `${config.businessHoursStart}–${config.businessHoursEnd} (${config.timezone})` : 'All hours'}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </PageContainer>

      <Dialog open={isCreateOpen} onOpenChange={(open) => {
        if (!open) {
          setIsCreateOpen(false);
          setSelectedConfig(null);
          setFormData(defaultForm);
        }
      }}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{selectedConfig ? 'Edit SLA Policy' : 'Create SLA Policy'}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <Label htmlFor="name">Policy Name</Label>
              <Input
                id="name"
                value={formData.name}
                onChange={(e) => setFormData(prev => ({ ...prev, name: e.target.value }))}
                placeholder="e.g., Standard SLA Policy"
                data-testid="input-sla-name"
              />
            </div>
            <div>
              <Label htmlFor="description">Description (optional)</Label>
              <Input
                id="description"
                value={formData.description}
                onChange={(e) => setFormData(prev => ({ ...prev, description: e.target.value }))}
                placeholder="Brief description of this policy"
              />
            </div>

            <div>
              <p className="text-sm font-medium text-foreground/80 mb-2">
                Response &amp; Resolution Targets (minutes)
              </p>
              <div className="border rounded-lg overflow-hidden">
                <table className="w-full text-sm">
                  <thead className="bg-muted">
                    <tr>
                      <th className="px-3 py-2 text-left font-medium text-muted-foreground">Severity</th>
                      <th className="px-3 py-2 text-left font-medium text-muted-foreground">
                        <span className="flex items-center gap-1"><Timer className="h-3.5 w-3.5 text-yellow-500" /> Response (min)</span>
                      </th>
                      <th className="px-3 py-2 text-left font-medium text-muted-foreground">
                        <span className="flex items-center gap-1"><CheckCircle className="h-3.5 w-3.5 text-green-500" /> Resolution (min)</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {severities.map(({ key, label, color }) => (
                      <tr key={key} className="border-t">
                        <td className="px-3 py-2">
                          <Badge className={`${color} text-xs`}>{label}</Badge>
                        </td>
                        <td className="px-3 py-2">
                          <Input
                            type="number"
                            min={1}
                            value={formData[`${key}ResponseMinutes` as keyof typeof formData] as number}
                            onChange={(e) => setNum(`${key}ResponseMinutes`, e.target.value, 15)}
                            className="h-8 w-24"
                            data-testid={`input-${key}-response`}
                          />
                        </td>
                        <td className="px-3 py-2">
                          <Input
                            type="number"
                            min={1}
                            value={formData[`${key}ResolutionMinutes` as keyof typeof formData] as number}
                            onChange={(e) => setNum(`${key}ResolutionMinutes`, e.target.value, 60)}
                            className="h-8 w-24"
                            data-testid={`input-${key}-resolution`}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Switch
                  checked={formData.businessHoursOnly}
                  onCheckedChange={(checked) => setFormData(prev => ({ ...prev, businessHoursOnly: checked }))}
                  data-testid="switch-business-hours"
                />
                <Label>Business hours only</Label>
              </div>
              <div className="flex items-center gap-2">
                <Switch
                  checked={formData.isDefault}
                  onCheckedChange={(checked) => setFormData(prev => ({ ...prev, isDefault: checked }))}
                  data-testid="switch-default"
                />
                <Label>Set as default policy</Label>
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => {
              setIsCreateOpen(false);
              setSelectedConfig(null);
              setFormData(defaultForm);
            }}>
              Cancel
            </Button>
            <Button
              onClick={() => createMutation.mutate(formData)}
              disabled={createMutation.isPending || !formData.name}
              data-testid="btn-save-sla"
            >
              {createMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              {selectedConfig ? 'Update Policy' : 'Create Policy'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
    </RoleGuard>
  );
}
