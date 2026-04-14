import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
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

interface SLAConfig {
  id: string;
  name: string;
  severity: string;
  acknowledgeTimeMinutes: number;
  resolveTimeMinutes: number;
  escalateAfterMinutes?: number;
  escalateTo?: string;
  notifyOnBreach: boolean;
  isEnabled: boolean;
  tenantId: string;
  createdAt: string;
  updatedAt?: string;
}

interface SLAMetrics {
  totalAlerts: number;
  acknowledgedOnTime: number;
  resolvedOnTime: number;
  breached: number;
  acknowledgeCompliance: number;
  resolveCompliance: number;
}

const severityColors: Record<string, string> = {
  critical: "bg-red-500 text-white",
  high: "bg-orange-500 text-white",
  medium: "bg-yellow-500 text-black",
  low: "bg-blue-500 text-white",
  informational: "bg-gray-500 text-white"
};

export default function SLAConfiguration() {
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [selectedConfig, setSelectedConfig] = useState<SLAConfig | null>(null);
  const [formData, setFormData] = useState({
    name: "",
    severity: "medium",
    acknowledgeTimeMinutes: 15,
    resolveTimeMinutes: 60,
    escalateAfterMinutes: 30,
    escalateTo: "",
    notifyOnBreach: true,
    isEnabled: true
  });
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: configs = [], isLoading } = useQuery<SLAConfig[]>({
    queryKey: ['/api/siem/sla-configs'],
  });

  const { data: metrics } = useQuery<SLAMetrics>({
    queryKey: ['/api/siem/sla-metrics'],
  });

  const createMutation = useMutation({
    mutationFn: async (data: any) => {
      return apiJson('/api/siem/sla-configs', 'POST', data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/sla-configs'] });
      toast({ title: "SLA created", description: "SLA configuration has been created." });
      setIsCreateOpen(false);
      resetForm();
    },
    onError: () => {
      toast({ title: "Error", description: "Failed to create SLA config.", variant: "destructive" });
    }
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/siem/sla-configs/${id}`, 'DELETE');
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/sla-configs'] });
      toast({ title: "SLA deleted", description: "SLA configuration has been removed." });
    },
    onError: () => {
      toast({ title: "Error", description: "Failed to delete SLA config.", variant: "destructive" });
    }
  });

  const resetForm = () => {
    setFormData({
      name: "",
      severity: "medium",
      acknowledgeTimeMinutes: 15,
      resolveTimeMinutes: 60,
      escalateAfterMinutes: 30,
      escalateTo: "",
      notifyOnBreach: true,
      isEnabled: true
    });
  };

  const formatTime = (minutes: number) => {
    if (minutes < 60) return `${minutes}m`;
    const hours = Math.floor(minutes / 60);
    const mins = minutes % 60;
    return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
  };

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
      <SIEMNavigation title="SLA Configuration" />
      
      <div className="container mx-auto py-6 px-4">
          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="text-2xl font-semibold text-gray-900 dark:text-white" data-testid="page-title">
                SLA Configuration
              </h1>
              <p className="text-sm text-gray-500 dark:text-gray-400">
                Set response time targets and escalation rules by severity
              </p>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" onClick={() => queryClient.invalidateQueries({ queryKey: ['/api/siem/sla-configs'] })}>
                <RefreshCw className="h-4 w-4 mr-2" />
                Refresh
              </Button>
              <Button onClick={() => setIsCreateOpen(true)} data-testid="btn-create-sla">
                <Plus className="h-4 w-4 mr-2" />
                Add SLA
              </Button>
            </div>
          </div>

          <div className="grid grid-cols-4 gap-4 mb-6">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-gray-500">SLA Configs</p>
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
                    <p className="text-sm font-medium text-gray-500">Ack Compliance</p>
                    <p className="text-3xl font-bold text-green-600">
                      {metrics?.acknowledgeCompliance?.toFixed(0) || 0}%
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
                    <p className="text-sm font-medium text-gray-500">Resolve Compliance</p>
                    <p className="text-3xl font-bold text-purple-600">
                      {metrics?.resolveCompliance?.toFixed(0) || 0}%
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
                    <p className="text-sm font-medium text-gray-500">SLA Breaches</p>
                    <p className="text-3xl font-bold text-red-600">{metrics?.breached || 0}</p>
                  </div>
                  <AlertTriangle className="h-8 w-8 text-red-500" />
                </div>
              </CardContent>
            </Card>
          </div>

          <Card data-testid="card-sla-list">
            <CardHeader>
              <CardTitle>SLA Configurations ({configs.length})</CardTitle>
              <CardDescription>Response time targets and escalation rules by severity level</CardDescription>
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin text-gray-400" />
                </div>
              ) : configs.length === 0 ? (
                <div className="text-center py-12 text-gray-500">
                  <Clock className="h-12 w-12 mx-auto mb-4 text-gray-400" />
                  <p>No SLA configurations defined</p>
                  <Button className="mt-4" onClick={() => setIsCreateOpen(true)}>
                    <Plus className="h-4 w-4 mr-2" />
                    Create First SLA
                  </Button>
                </div>
              ) : (
                <div className="space-y-3">
                  {configs.map((config: SLAConfig) => (
                    <div
                      key={config.id}
                      className="border rounded-lg p-4 hover:bg-gray-50 dark:hover:bg-gray-800 transition-colors"
                      data-testid={`sla-row-${config.id}`}
                    >
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                          <div className="flex items-center gap-2 mb-2">
                            <span className="font-medium text-gray-900 dark:text-white">{config.name}</span>
                            <Badge className={severityColors[config.severity]}>{config.severity}</Badge>
                            {!config.isEnabled && <Badge variant="secondary">Disabled</Badge>}
                          </div>
                          <div className="grid grid-cols-4 gap-4 text-sm">
                            <div className="flex items-center gap-2">
                              <Timer className="h-4 w-4 text-yellow-500" />
                              <span className="text-gray-500">Acknowledge:</span>
                              <span className="font-medium">{formatTime(config.acknowledgeTimeMinutes)}</span>
                            </div>
                            <div className="flex items-center gap-2">
                              <CheckCircle className="h-4 w-4 text-green-500" />
                              <span className="text-gray-500">Resolve:</span>
                              <span className="font-medium">{formatTime(config.resolveTimeMinutes)}</span>
                            </div>
                            {config.escalateAfterMinutes && (
                              <div className="flex items-center gap-2">
                                <AlertTriangle className="h-4 w-4 text-orange-500" />
                                <span className="text-gray-500">Escalate:</span>
                                <span className="font-medium">{formatTime(config.escalateAfterMinutes)}</span>
                              </div>
                            )}
                            <div className="flex items-center gap-2">
                              {config.notifyOnBreach ? (
                                <Badge variant="outline" className="text-xs">
                                  <CheckCircle className="h-3 w-3 mr-1" />
                                  Notify on breach
                                </Badge>
                              ) : (
                                <Badge variant="secondary" className="text-xs">No notifications</Badge>
                              )}
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              setSelectedConfig(config);
                              setFormData({
                                name: config.name,
                                severity: config.severity,
                                acknowledgeTimeMinutes: config.acknowledgeTimeMinutes,
                                resolveTimeMinutes: config.resolveTimeMinutes,
                                escalateAfterMinutes: config.escalateAfterMinutes || 30,
                                escalateTo: config.escalateTo || "",
                                notifyOnBreach: config.notifyOnBreach,
                                isEnabled: config.isEnabled
                              });
                              setIsCreateOpen(true);
                            }}
                            data-testid={`btn-edit-${config.id}`}
                          >
                            <Edit className="h-4 w-4" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-red-500 hover:text-red-700"
                            onClick={() => {
                              if (confirm('Are you sure you want to delete this SLA config?')) {
                                deleteMutation.mutate(config.id);
                              }
                            }}
                            data-testid={`btn-delete-${config.id}`}
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          <Card className="mt-6">
            <CardHeader>
              <CardTitle>Default SLA Targets</CardTitle>
              <CardDescription>Recommended response times by severity level</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-5 gap-4">
                {[
                  { severity: 'critical', ack: '5m', resolve: '1h', color: 'red' },
                  { severity: 'high', ack: '15m', resolve: '4h', color: 'orange' },
                  { severity: 'medium', ack: '30m', resolve: '8h', color: 'yellow' },
                  { severity: 'low', ack: '1h', resolve: '24h', color: 'blue' },
                  { severity: 'informational', ack: '4h', resolve: '72h', color: 'gray' }
                ].map((item) => (
                  <div key={item.severity} className="border rounded-lg p-4 text-center">
                    <Badge className={severityColors[item.severity]}>{item.severity}</Badge>
                    <div className="mt-3">
                      <p className="text-xs text-gray-500">Acknowledge</p>
                      <p className="text-lg font-bold">{item.ack}</p>
                    </div>
                    <div className="mt-2">
                      <p className="text-xs text-gray-500">Resolve</p>
                      <p className="text-lg font-bold">{item.resolve}</p>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>

      <Dialog open={isCreateOpen} onOpenChange={(open) => {
        if (!open) {
          setIsCreateOpen(false);
          setSelectedConfig(null);
          resetForm();
        }
      }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{selectedConfig ? 'Edit SLA Configuration' : 'Create SLA Configuration'}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <Label htmlFor="name">SLA Name</Label>
              <Input
                id="name"
                value={formData.name}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                placeholder="e.g., Critical Response SLA"
                data-testid="input-sla-name"
              />
            </div>
            <div>
              <Label htmlFor="severity">Severity Level</Label>
              <Select value={formData.severity} onValueChange={(v) => setFormData({ ...formData, severity: v })}>
                <SelectTrigger data-testid="select-severity">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                  <SelectItem value="informational">Informational</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <Label htmlFor="ackTime">Acknowledge Time (minutes)</Label>
                <Input
                  id="ackTime"
                  type="number"
                  value={formData.acknowledgeTimeMinutes}
                  onChange={(e) => setFormData({ ...formData, acknowledgeTimeMinutes: parseInt(e.target.value) || 15 })}
                  data-testid="input-ack-time"
                />
              </div>
              <div>
                <Label htmlFor="resolveTime">Resolve Time (minutes)</Label>
                <Input
                  id="resolveTime"
                  type="number"
                  value={formData.resolveTimeMinutes}
                  onChange={(e) => setFormData({ ...formData, resolveTimeMinutes: parseInt(e.target.value) || 60 })}
                  data-testid="input-resolve-time"
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <Label htmlFor="escalateTime">Escalate After (minutes)</Label>
                <Input
                  id="escalateTime"
                  type="number"
                  value={formData.escalateAfterMinutes}
                  onChange={(e) => setFormData({ ...formData, escalateAfterMinutes: parseInt(e.target.value) || 30 })}
                  data-testid="input-escalate-time"
                />
              </div>
              <div>
                <Label htmlFor="escalateTo">Escalate To</Label>
                <Input
                  id="escalateTo"
                  value={formData.escalateTo}
                  onChange={(e) => setFormData({ ...formData, escalateTo: e.target.value })}
                  placeholder="e.g., security-team"
                  data-testid="input-escalate-to"
                />
              </div>
            </div>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Switch
                  checked={formData.notifyOnBreach}
                  onCheckedChange={(checked) => setFormData({ ...formData, notifyOnBreach: checked })}
                  data-testid="switch-notify"
                />
                <Label>Notify on SLA Breach</Label>
              </div>
              <div className="flex items-center gap-2">
                <Switch
                  checked={formData.isEnabled}
                  onCheckedChange={(checked) => setFormData({ ...formData, isEnabled: checked })}
                  data-testid="switch-enabled"
                />
                <Label>Enabled</Label>
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => {
              setIsCreateOpen(false);
              setSelectedConfig(null);
              resetForm();
            }}>
              Cancel
            </Button>
            <Button
              onClick={() => createMutation.mutate(formData)}
              disabled={createMutation.isPending || !formData.name}
              data-testid="btn-save-sla"
            >
              {createMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              {selectedConfig ? 'Update SLA' : 'Create SLA'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
