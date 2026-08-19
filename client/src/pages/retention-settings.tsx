import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger } from "@/components/ui/alert-dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiJson, queryClient } from "@/lib/queryClient";
import { 
  Calendar, 
  Shield, 
  Archive, 
  Clock,
  Settings,
  Save,
  Info,
  Plus,
  Pencil,
  Trash2,
  Star,
  AlertTriangle,
  FileText,
  Database,
  Brain,
  Bell,
  CheckCircle,
  Loader2
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import type { RetentionPolicy } from "@shared/schema";

interface StorageUsageSummary {
  totalLogCount: number;
  hotTierLogs: number;
  warmTierLogs: number;
  coldTierLogs: number;
  archiveTierLogs: number;
}

const formatCount = (n: number | null | undefined): string => (Number(n) || 0).toLocaleString();

type ComplianceMode = "HIPAA" | "SOC2" | "PCI-DSS" | "GDPR" | "custom" | "";

interface PolicyFormData {
  name: string;
  description: string;
  isDefault: boolean;
  iocRetentionDays: number;
  offenseRetentionDays: number;
  logRetentionDays: number;
  alertRetentionDays: number;
  reportRetentionDays: number;
  aiInsightRetentionDays: number;
  autoDeleteEnabled: boolean;
  complianceMode: ComplianceMode;
}

const defaultPolicyForm: PolicyFormData = {
  name: '',
  description: '',
  isDefault: false,
  iocRetentionDays: 90,
  offenseRetentionDays: 365,
  logRetentionDays: 90,
  alertRetentionDays: 180,
  reportRetentionDays: 730,
  aiInsightRetentionDays: 365,
  autoDeleteEnabled: false,
  complianceMode: '',
};

const compliancePresets: Record<string, Partial<PolicyFormData>> = {
  HIPAA: {
    iocRetentionDays: 730,
    offenseRetentionDays: 2555,
    logRetentionDays: 2555,
    alertRetentionDays: 2555,
    reportRetentionDays: 2555,
    aiInsightRetentionDays: 2555,
    complianceMode: 'HIPAA',
  },
  SOC2: {
    iocRetentionDays: 365,
    offenseRetentionDays: 365,
    logRetentionDays: 365,
    alertRetentionDays: 365,
    reportRetentionDays: 730,
    aiInsightRetentionDays: 365,
    complianceMode: 'SOC2',
  },
  'PCI-DSS': {
    iocRetentionDays: 365,
    offenseRetentionDays: 365,
    logRetentionDays: 365,
    alertRetentionDays: 365,
    reportRetentionDays: 365,
    aiInsightRetentionDays: 365,
    complianceMode: 'PCI-DSS',
  },
  GDPR: {
    iocRetentionDays: 90,
    offenseRetentionDays: 180,
    logRetentionDays: 90,
    alertRetentionDays: 90,
    reportRetentionDays: 365,
    aiInsightRetentionDays: 180,
    autoDeleteEnabled: true,
    complianceMode: 'GDPR',
  },
};

const getComplianceBadgeColor = (mode: string) => {
  switch (mode) {
    case 'HIPAA': return 'bg-blue-500/20 text-blue-400 border-blue-500/30';
    case 'SOC2': return 'bg-green-500/20 text-green-400 border-green-500/30';
    case 'PCI-DSS': return 'bg-purple-500/20 text-purple-400 border-purple-500/30';
    case 'GDPR': return 'bg-amber-500/20 text-amber-400 border-amber-500/30';
    default: return 'bg-gray-500/20 text-gray-700 dark:text-gray-400 border-gray-500/30';
  }
};

const formatDays = (days: number) => {
  if (days >= 365) {
    const years = Math.floor(days / 365);
    const remainingDays = days % 365;
    if (remainingDays === 0) return `${years} year${years > 1 ? 's' : ''}`;
    return `${years}y ${remainingDays}d`;
  }
  return `${days} days`;
};

const RetentionCard = ({ 
  icon: Icon, 
  title, 
  days, 
  description, 
  color 
}: { 
  icon: any; 
  title: string; 
  days: number; 
  description: string; 
  color: string;
}) => (
  <Card className="border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-900/50">
    <CardContent className="p-4">
      <div className="flex items-center gap-3 mb-2">
        <div className={`p-2 rounded-lg ${color}`}>
          <Icon className="h-4 w-4" />
        </div>
        <div className="flex-1">
          <h4 className="text-sm font-medium text-gray-900 dark:text-white">{title}</h4>
          <p className="text-xs text-gray-500 dark:text-gray-400">{description}</p>
        </div>
      </div>
      <div className="text-2xl font-bold text-gray-900 dark:text-white">{formatDays(days)}</div>
    </CardContent>
  </Card>
);

export default function RetentionSettings() {
  const { toast } = useToast();
  const [isFormOpen, setIsFormOpen] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<RetentionPolicy | null>(null);
  const [formData, setFormData] = useState<PolicyFormData>(defaultPolicyForm);

  const { data: policies = [], isLoading, isError: policiesError } = useQuery<RetentionPolicy[]>({
    queryKey: ['/api/retention-policies'],
  });

  const { data: defaultPolicy } = useQuery<RetentionPolicy>({
    queryKey: ['/api/retention-policies/default'],
  });

  // What the policies below actually govern: how many logs currently exist in
  // each storage tier for this tenant (resident hot/warm rows + archived
  // cold/frozen row counts).
  const { data: usage } = useQuery<StorageUsageSummary>({
    queryKey: ['/api/storage/usage'],
  });

  const createMutation = useMutation({
    mutationFn: (data: PolicyFormData) => apiJson<RetentionPolicy>('/api/retention-policies', 'POST', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/retention-policies'] });
      // Also refresh the "Active Policy" card, which reads a separate default query.
      queryClient.invalidateQueries({ queryKey: ['/api/retention-policies/default'] });
      toast({ title: "Success", description: "Retention policy created successfully" });
      resetForm();
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: PolicyFormData }) => 
      apiJson<RetentionPolicy>(`/api/retention-policies/${id}`, 'PATCH', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/retention-policies'] });
      // Also refresh the "Active Policy" card, which reads a separate default query.
      queryClient.invalidateQueries({ queryKey: ['/api/retention-policies/default'] });
      toast({ title: "Success", description: "Retention policy updated successfully" });
      resetForm();
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/retention-policies/${id}`, 'DELETE'),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/retention-policies'] });
      // Also refresh the "Active Policy" card, which reads a separate default query.
      queryClient.invalidateQueries({ queryKey: ['/api/retention-policies/default'] });
      toast({ title: "Success", description: "Retention policy deleted successfully" });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const resetForm = () => {
    setFormData(defaultPolicyForm);
    setEditingPolicy(null);
    setIsFormOpen(false);
  };

  const handleEdit = (policy: RetentionPolicy) => {
    setEditingPolicy(policy);
    setFormData({
      name: policy.name,
      description: policy.description || '',
      isDefault: policy.isDefault || false,
      iocRetentionDays: policy.iocRetentionDays || 90,
      offenseRetentionDays: policy.offenseRetentionDays || 365,
      logRetentionDays: policy.logRetentionDays || 90,
      alertRetentionDays: policy.alertRetentionDays || 180,
      reportRetentionDays: policy.reportRetentionDays || 730,
      aiInsightRetentionDays: policy.aiInsightRetentionDays || 365,
      autoDeleteEnabled: policy.autoDeleteEnabled || false,
      complianceMode: (policy.complianceMode as ComplianceMode) || '',
    });
    setIsFormOpen(true);
  };

  const handleSubmit = () => {
    if (!formData.name.trim()) {
      toast({ title: "Error", description: "Policy name is required", variant: "destructive" });
      return;
    }
    
    if (editingPolicy) {
      updateMutation.mutate({ id: editingPolicy.id, data: formData });
    } else {
      createMutation.mutate(formData);
    }
  };

  const applyCompliancePreset = (preset: string) => {
    const presetData = compliancePresets[preset];
    if (presetData) {
      setFormData(prev => ({ ...prev, ...presetData }));
    }
  };

  const activePolicy = defaultPolicy || policies.find(p => p.isDefault);

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
      <SIEMNavigation title="Data Retention Settings" icon={Calendar} />
      <main className="container mx-auto py-6 px-4">
        <div className="flex items-center justify-between mb-6">
          <div>
            <h1 className="text-2xl font-bold text-gray-900 dark:text-white flex items-center gap-2">
              <Calendar className="h-6 w-6 text-cyan-400" />
              Data Retention Settings
            </h1>
            <p className="text-gray-500 dark:text-gray-400 mt-1">
              Configure global and tenant-specific data retention policies
            </p>
          </div>
          <Button 
            onClick={() => { resetForm(); setIsFormOpen(true); }}
            className="bg-cyan-600 hover:bg-cyan-700"
            data-testid="button-create-policy"
          >
            <Plus className="h-4 w-4 mr-2" />
            Create Policy
          </Button>
        </div>

        {usage && (
          <Card className="mb-6 border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-900/50">
            <CardContent className="p-4">
              <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
                <div>
                  <p className="text-sm text-gray-500 dark:text-gray-400">Total Logs</p>
                  <p className="text-2xl font-bold text-gray-900 dark:text-white" data-testid="text-retention-total-logs">{formatCount(usage.totalLogCount)}</p>
                </div>
                <div>
                  <p className="text-sm text-gray-500 dark:text-gray-400">Hot Tier</p>
                  <p className="text-2xl font-bold text-gray-900 dark:text-white" data-testid="text-retention-hot-logs">{formatCount(usage.hotTierLogs)}</p>
                </div>
                <div>
                  <p className="text-sm text-gray-500 dark:text-gray-400">Warm Tier</p>
                  <p className="text-2xl font-bold text-gray-900 dark:text-white" data-testid="text-retention-warm-logs">{formatCount(usage.warmTierLogs)}</p>
                </div>
                <div>
                  <p className="text-sm text-gray-500 dark:text-gray-400">Cold Tier</p>
                  <p className="text-2xl font-bold text-gray-900 dark:text-white" data-testid="text-retention-cold-logs">{formatCount(usage.coldTierLogs)}</p>
                </div>
                <div>
                  <p className="text-sm text-gray-500 dark:text-gray-400">Archived</p>
                  <p className="text-2xl font-bold text-gray-900 dark:text-white" data-testid="text-retention-archive-logs">{formatCount(usage.archiveTierLogs)}</p>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {activePolicy && (
          <Card className="mb-6 border-cyan-500/30 bg-gradient-to-r from-cyan-500/5 to-transparent">
            <CardHeader>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <Star className="h-5 w-5 text-cyan-400" />
                  <div>
                    <CardTitle className="text-gray-900 dark:text-white">Active Policy: {activePolicy.name}</CardTitle>
                    <CardDescription>{activePolicy.description || "Platform default retention settings"}</CardDescription>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {activePolicy.complianceMode && (
                    <Badge className={getComplianceBadgeColor(activePolicy.complianceMode)}>
                      {activePolicy.complianceMode}
                    </Badge>
                  )}
                  {activePolicy.autoDeleteEnabled && (
                    <Badge className="bg-red-500/20 text-red-400 border-red-500/30">
                      Auto-Delete
                    </Badge>
                  )}
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
                <RetentionCard 
                  icon={Shield} 
                  title="IOCs" 
                  days={activePolicy.iocRetentionDays || 90}
                  description="IP, domain, hash artifacts"
                  color="bg-purple-500/20 text-purple-400"
                />
                <RetentionCard 
                  icon={AlertTriangle} 
                  title="Offenses" 
                  days={activePolicy.offenseRetentionDays || 365}
                  description="Closed offense history"
                  color="bg-red-500/20 text-red-400"
                />
                <RetentionCard 
                  icon={Database} 
                  title="Raw Logs" 
                  days={activePolicy.logRetentionDays || 90}
                  description="Security log data"
                  color="bg-blue-500/20 text-blue-400"
                />
                <RetentionCard 
                  icon={Bell} 
                  title="Alerts" 
                  days={activePolicy.alertRetentionDays || 180}
                  description="Security alerts"
                  color="bg-amber-500/20 text-amber-400"
                />
                <RetentionCard 
                  icon={FileText} 
                  title="Reports" 
                  days={activePolicy.reportRetentionDays || 730}
                  description="Generated reports"
                  color="bg-green-500/20 text-green-400"
                />
                <RetentionCard 
                  icon={Brain} 
                  title="AI Insights" 
                  days={activePolicy.aiInsightRetentionDays || 365}
                  description="AI analysis results"
                  color="bg-cyan-500/20 text-cyan-400"
                />
              </div>
            </CardContent>
          </Card>
        )}

        <Card className="border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-900/50">
          <CardHeader>
            <CardTitle className="text-gray-900 dark:text-white flex items-center gap-2">
              <Archive className="h-5 w-5 text-gray-500 dark:text-gray-400" />
              All Retention Policies
            </CardTitle>
            <CardDescription>
              Manage global and tenant-specific retention policies
            </CardDescription>
          </CardHeader>
          <CardContent>
            {isLoading ? (
              <div className="flex items-center justify-center py-8">
                <Clock className="h-6 w-6 text-gray-500 dark:text-gray-400 animate-spin" />
              </div>
            ) : policiesError ? (
              <div className="text-center py-8 text-red-500">
                <p>Failed to load retention policies. Please refresh the page.</p>
              </div>
            ) : policies.length === 0 ? (
              <div className="text-center py-8">
                <Archive className="h-12 w-12 mx-auto text-gray-600 mb-3" />
                <h3 className="text-lg font-medium text-gray-600 dark:text-gray-400">No Retention Policies</h3>
                <p className="text-sm text-gray-500 dark:text-gray-400 mt-1">
                  Create your first retention policy to manage data lifecycle
                </p>
                <Button 
                  onClick={() => { resetForm(); setIsFormOpen(true); }}
                  className="mt-4 bg-cyan-600 hover:bg-cyan-700"
                  data-testid="button-create-first-policy"
                >
                  <Plus className="h-4 w-4 mr-2" />
                  Create Policy
                </Button>
              </div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow className="border-gray-200 dark:border-gray-700">
                    <TableHead className="text-gray-500 dark:text-gray-400">Name</TableHead>
                    <TableHead className="text-gray-500 dark:text-gray-400">Compliance</TableHead>
                    <TableHead className="text-gray-500 dark:text-gray-400">IOCs</TableHead>
                    <TableHead className="text-gray-500 dark:text-gray-400">Offenses</TableHead>
                    <TableHead className="text-gray-500 dark:text-gray-400">Logs</TableHead>
                    <TableHead className="text-gray-500 dark:text-gray-400">Auto-Delete</TableHead>
                    <TableHead className="text-gray-500 dark:text-gray-400">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {policies.map((policy) => (
                    <TableRow key={policy.id} className="border-gray-200 dark:border-gray-700" data-testid={`row-policy-${policy.id}`}>
                      <TableCell className="text-gray-900 dark:text-white">
                        <div className="flex items-center gap-2">
                          {policy.isDefault && <Star className="h-4 w-4 text-yellow-400" />}
                          <span>{policy.name}</span>
                        </div>
                      </TableCell>
                      <TableCell>
                        {policy.complianceMode ? (
                          <Badge className={getComplianceBadgeColor(policy.complianceMode)}>
                            {policy.complianceMode}
                          </Badge>
                        ) : (
                          <span className="text-gray-500 dark:text-gray-400">Custom</span>
                        )}
                      </TableCell>
                      <TableCell className="text-gray-600 dark:text-gray-300">{formatDays(policy.iocRetentionDays || 90)}</TableCell>
                      <TableCell className="text-gray-600 dark:text-gray-300">{formatDays(policy.offenseRetentionDays || 365)}</TableCell>
                      <TableCell className="text-gray-600 dark:text-gray-300">{formatDays(policy.logRetentionDays || 90)}</TableCell>
                      <TableCell>
                        {policy.autoDeleteEnabled ? (
                          <CheckCircle className="h-4 w-4 text-green-400" />
                        ) : (
                          <span className="text-gray-500 dark:text-gray-400">-</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => handleEdit(policy)}
                            className="text-gray-400 hover:text-white"
                            data-testid={`button-edit-policy-${policy.id}`}
                            aria-label="Edit retention policy"
                            title="Edit policy"
                          >
                            <Pencil className="h-4 w-4" />
                          </Button>
                          {!policy.isDefault && (
                            <AlertDialog>
                              <AlertDialogTrigger asChild>
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  className="text-red-400 hover:text-red-300"
                                  data-testid={`button-delete-policy-${policy.id}`}
                                  aria-label="Delete retention policy"
                                  title="Delete policy"
                                >
                                  <Trash2 className="h-4 w-4" />
                                </Button>
                              </AlertDialogTrigger>
                              <AlertDialogContent className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-700">
                                <AlertDialogHeader>
                                  <AlertDialogTitle className="text-gray-900 dark:text-white">Delete Retention Policy</AlertDialogTitle>
                                  <AlertDialogDescription>
                                    Are you sure you want to delete "{policy.name}"? This action cannot be undone.
                                  </AlertDialogDescription>
                                </AlertDialogHeader>
                                <AlertDialogFooter>
                                  <AlertDialogCancel className="bg-gray-100 dark:bg-gray-800 text-gray-900 dark:text-white border-gray-300 dark:border-gray-700 hover:bg-gray-200 dark:hover:bg-gray-700">
                                    Cancel
                                  </AlertDialogCancel>
                                  <AlertDialogAction
                                    onClick={() => deleteMutation.mutate(policy.id)}
                                    disabled={deleteMutation.isPending && deleteMutation.variables === policy.id}
                                    className="bg-red-600 hover:bg-red-700"
                                  >
                                    {deleteMutation.isPending && deleteMutation.variables === policy.id ? (
                                      <><Loader2 className="h-3 w-3 mr-2 animate-spin" />Deleting…</>
                                    ) : "Delete"}
                                  </AlertDialogAction>
                                </AlertDialogFooter>
                              </AlertDialogContent>
                            </AlertDialog>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Dialog open={isFormOpen} onOpenChange={setIsFormOpen}>
          <DialogContent className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-700 max-w-2xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle className="text-gray-900 dark:text-white">
                {editingPolicy ? 'Edit Retention Policy' : 'Create Retention Policy'}
              </DialogTitle>
              <DialogDescription>
                Configure data retention periods for different data types
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-6 py-4">
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label className="text-gray-700 dark:text-gray-300">Policy Name</Label>
                  <Input
                    value={formData.name}
                    onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                    placeholder="e.g., HIPAA Compliant, Standard, etc."
                    className=""
                    data-testid="input-policy-name"
                  />
                </div>
                <div className="space-y-2">
                  <Label className="text-gray-700 dark:text-gray-300">Compliance Preset</Label>
                  <Select onValueChange={applyCompliancePreset}>
                    <SelectTrigger className="" data-testid="select-compliance-preset">
                      <SelectValue placeholder="Apply preset..." />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="HIPAA">HIPAA (7 years)</SelectItem>
                      <SelectItem value="SOC2">SOC 2 (1 year)</SelectItem>
                      <SelectItem value="PCI-DSS">PCI-DSS (1 year)</SelectItem>
                      <SelectItem value="GDPR">GDPR (Minimization)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="space-y-2">
                <Label className="text-gray-700 dark:text-gray-300">Description</Label>
                <Textarea
                  value={formData.description}
                  onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                  placeholder="Describe the purpose of this retention policy..."
                  className=""
                  data-testid="input-policy-description"
                />
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div className="flex items-center justify-between p-4 bg-gray-100 dark:bg-gray-800 rounded-lg">
                  <div>
                    <Label className="text-gray-700 dark:text-gray-300">Set as Default</Label>
                    <p className="text-xs text-gray-500 dark:text-gray-400">Use for all new data</p>
                  </div>
                  <Switch
                    checked={formData.isDefault}
                    onCheckedChange={(checked) => setFormData({ ...formData, isDefault: checked })}
                    data-testid="switch-is-default"
                  />
                </div>
                <div className="flex items-center justify-between p-4 bg-gray-100 dark:bg-gray-800 rounded-lg">
                  <div>
                    <Label className="text-gray-700 dark:text-gray-300">Auto-Delete</Label>
                    <p className="text-xs text-gray-500 dark:text-gray-400">Purge expired data</p>
                  </div>
                  <Switch
                    checked={formData.autoDeleteEnabled}
                    onCheckedChange={(checked) => setFormData({ ...formData, autoDeleteEnabled: checked })}
                    data-testid="switch-auto-delete"
                  />
                </div>
              </div>

              <div className="space-y-4">
                <h4 className="text-sm font-medium text-gray-700 dark:text-gray-300 flex items-center gap-2">
                  <Clock className="h-4 w-4" />
                  Retention Periods (days)
                </h4>
                
                <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
                  <div className="space-y-2">
                    <Label className="text-gray-600 dark:text-gray-400 text-xs flex items-center gap-1">
                      <Shield className="h-3 w-3" /> IOC Artifacts
                    </Label>
                    <NumberInput
                      min={1}
                      max={3650}
                      fallback={90}
                      value={formData.iocRetentionDays}
                      onValueChange={(v) => setFormData({ ...formData, iocRetentionDays: v })}
                      className=""
                      data-testid="input-ioc-retention"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-gray-600 dark:text-gray-400 text-xs flex items-center gap-1">
                      <AlertTriangle className="h-3 w-3" /> Offenses
                    </Label>
                    <NumberInput
                      min={1}
                      max={3650}
                      fallback={365}
                      value={formData.offenseRetentionDays}
                      onValueChange={(v) => setFormData({ ...formData, offenseRetentionDays: v })}
                      className=""
                      data-testid="input-offense-retention"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-gray-600 dark:text-gray-400 text-xs flex items-center gap-1">
                      <Database className="h-3 w-3" /> Raw Logs
                    </Label>
                    <NumberInput
                      min={1}
                      max={3650}
                      fallback={90}
                      value={formData.logRetentionDays}
                      onValueChange={(v) => setFormData({ ...formData, logRetentionDays: v })}
                      className=""
                      data-testid="input-log-retention"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-gray-600 dark:text-gray-400 text-xs flex items-center gap-1">
                      <Bell className="h-3 w-3" /> Alerts
                    </Label>
                    <NumberInput
                      min={1}
                      max={3650}
                      fallback={180}
                      value={formData.alertRetentionDays}
                      onValueChange={(v) => setFormData({ ...formData, alertRetentionDays: v })}
                      className=""
                      data-testid="input-alert-retention"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-gray-600 dark:text-gray-400 text-xs flex items-center gap-1">
                      <FileText className="h-3 w-3" /> Reports
                    </Label>
                    <NumberInput
                      min={1}
                      max={3650}
                      fallback={730}
                      value={formData.reportRetentionDays}
                      onValueChange={(v) => setFormData({ ...formData, reportRetentionDays: v })}
                      className=""
                      data-testid="input-report-retention"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-gray-600 dark:text-gray-400 text-xs flex items-center gap-1">
                      <Brain className="h-3 w-3" /> AI Insights
                    </Label>
                    <NumberInput
                      min={1}
                      max={3650}
                      fallback={365}
                      value={formData.aiInsightRetentionDays}
                      onValueChange={(v) => setFormData({ ...formData, aiInsightRetentionDays: v })}
                      className=""
                      data-testid="input-ai-retention"
                    />
                  </div>
                </div>
              </div>

              {formData.autoDeleteEnabled && (
                <div className="flex items-start gap-3 p-4 bg-amber-500/10 border border-amber-500/30 rounded-lg">
                  <AlertTriangle className="h-5 w-5 text-amber-400 shrink-0 mt-0.5" />
                  <div>
                    <h4 className="text-sm font-medium text-amber-400">Auto-Delete Warning</h4>
                    <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                      When enabled, data will be permanently deleted after the retention period expires.
                      Ensure this complies with your organization's data retention requirements.
                    </p>
                  </div>
                </div>
              )}
            </div>

            <DialogFooter>
              <Button
                variant="outline"
                onClick={resetForm}
                className="border-gray-300 dark:border-gray-600 text-gray-600 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800"
                data-testid="button-cancel-policy"
              >
                Cancel
              </Button>
              <Button
                onClick={handleSubmit}
                disabled={createMutation.isPending || updateMutation.isPending}
                className="bg-cyan-600 hover:bg-cyan-700"
                data-testid="button-save-policy"
              >
                <Save className="h-4 w-4 mr-2" />
                {editingPolicy ? 'Update Policy' : 'Create Policy'}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </main>
    </div>
    </RoleGuard>
  );
}
