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
import { Progress } from "@/components/ui/progress";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { 
  Plus,
  Search,
  FileText,
  Shield,
  Download,
  RefreshCw,
  Loader2,
  CheckCircle,
  AlertCircle,
  Calendar,
  ClipboardCheck,
  Check,
  Play,
  XCircle,
  Clock
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";

interface ComplianceReport {
  id: string;
  name: string;
  framework: string;
  description?: string;
  frameworkVersion?: string;
  scheduleFrequency?: string;
  isScheduled?: boolean;
  lastGeneratedAt?: string;
  nextScheduledRun?: string;
  generationCount?: number;
  tenantId: string;
  createdBy?: string;
  createdAt: string;
  updatedAt?: string;
}

interface ComplianceReportRun {
  id: string;
  reportId: string;
  status: string;
  overallScore?: number;
  passedControls?: number;
  failedControls?: number;
  partialControls?: number;
  notApplicableControls?: number;
  periodStart?: string;
  periodEnd?: string;
  generatedBy?: string;
  completedAt?: string;
  createdAt: string;
}

interface FrameworkTemplate {
  id: string;
  name: string;
  version: string;
  description: string;
  totalControls: number;
  controlCategories: { id: string; name: string; controlCount: number }[];
}

interface Control {
  controlId: string;
  title: string;
  description: string;
  category: string;
  requirement: string;
  automatedCheck: boolean;
}

const frameworkColors: Record<string, string> = {
  'pci_dss': "bg-blue-500 text-white",
  'pci-dss': "bg-blue-500 text-white",
  'hipaa': "bg-green-500 text-white",
  'soc2': "bg-purple-500 text-white",
  'nist': "bg-orange-500 text-white",
  'nist_csf': "bg-orange-500 text-white",
  'nist-csf': "bg-orange-500 text-white",
  'iso27001': "bg-red-500 text-white",
  'gdpr': "bg-yellow-500 text-gray-900",
  'cis_controls': "bg-teal-500 text-white",
  'custom': "bg-gray-500 text-white"
};

export default function Compliance() {
  const [searchQuery, setSearchQuery] = useState("");
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [selectedFramework, setSelectedFramework] = useState<string | null>(null);
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);
  const [formData, setFormData] = useState({
    name: "",
    framework: "",
    reportType: "assessment",
    scheduleFrequency: "monthly" as "daily" | "weekly" | "monthly" | "quarterly" | "annually",
    isScheduled: false
  });
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: reports = [], isLoading } = useQuery<ComplianceReport[]>({
    queryKey: ['/api/siem/compliance-reports'],
  });

  const { data: frameworks = [] } = useQuery<FrameworkTemplate[]>({
    queryKey: ['/api/siem/compliance-frameworks'],
  });

  const { data: frameworkControls = [], isError: controlsError } = useQuery<Control[]>({
    queryKey: ['/api/siem/compliance-frameworks', selectedFramework, 'controls'],
    enabled: !!selectedFramework,
    retry: 1,
  });

  const { data: reportRuns = [] } = useQuery<ComplianceReportRun[]>({
    queryKey: ['/api/siem/compliance-reports', selectedReportId, 'runs'],
    enabled: !!selectedReportId,
  });

  const createMutation = useMutation({
    mutationFn: async (data: any) => {
      return apiJson('/api/siem/compliance-reports', 'POST', data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/compliance-reports'] });
      toast({ title: "Report created", description: "Compliance report has been configured." });
      setIsCreateOpen(false);
      resetForm();
    },
    onError: () => {
      toast({ title: "Error", description: "Failed to create report.", variant: "destructive" });
    }
  });

  const generateFromTemplateMutation = useMutation({
    mutationFn: async (data: { framework: string; name?: string; schedule?: string }) => {
      return apiJson('/api/siem/compliance-reports/from-template', 'POST', data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/compliance-reports'] });
      toast({ title: "Report created", description: "Compliance report generated from framework template." });
    },
    onError: () => {
      toast({ title: "Error", description: "Failed to generate report from template.", variant: "destructive" });
    }
  });

  const generateRunMutation = useMutation({
    mutationFn: async (reportId: string) => {
      return apiJson(`/api/siem/compliance-reports/${reportId}/generate`, 'POST', {});
    },
    onSuccess: (_, reportId) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/compliance-reports'] });
      queryClient.invalidateQueries({ queryKey: ['/api/siem/compliance-reports', reportId, 'runs'] });
      toast({ title: "Report generating", description: "Compliance assessment has started. Results will be available shortly." });
    },
    onError: () => {
      toast({ title: "Error", description: "Failed to generate report.", variant: "destructive" });
    }
  });

  const resetForm = () => {
    setFormData({
      name: "",
      framework: "",
      reportType: "assessment",
      scheduleFrequency: "monthly",
      isScheduled: false
    });
  };

  const filteredReports = reports.filter((report: ComplianceReport) => {
    return report.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
           report.framework?.toLowerCase().includes(searchQuery.toLowerCase());
  });

  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'completed':
        return <Badge className="bg-green-500 text-white"><CheckCircle className="h-3 w-3 mr-1" />Completed</Badge>;
      case 'generating':
        return <Badge className="bg-yellow-500 text-gray-900"><Clock className="h-3 w-3 mr-1" />Generating</Badge>;
      case 'failed':
        return <Badge className="bg-red-500 text-white"><XCircle className="h-3 w-3 mr-1" />Failed</Badge>;
      default:
        return <Badge variant="outline">{status}</Badge>;
    }
  };

  const getScoreColor = (score: number) => {
    if (score >= 80) return 'text-green-600';
    if (score >= 60) return 'text-yellow-600';
    return 'text-red-600';
  };

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
      <SIEMNavigation title="Compliance Reports" />
      
      <div className="container mx-auto py-6 px-4">
          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="text-2xl font-semibold text-gray-900 dark:text-white" data-testid="page-title">
                Compliance Reports
              </h1>
              <p className="text-sm text-gray-500 dark:text-gray-400">
                Generate and schedule compliance assessments (PCI-DSS, HIPAA, SOC 2, NIST, ISO 27001)
              </p>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" onClick={() => queryClient.invalidateQueries({ queryKey: ['/api/siem/compliance-reports'] })}>
                <RefreshCw className="h-4 w-4 mr-2" />
                Refresh
              </Button>
              <Button onClick={() => setIsCreateOpen(true)} data-testid="btn-create-report">
                <Plus className="h-4 w-4 mr-2" />
                Create Report
              </Button>
            </div>
          </div>

          <div className="grid grid-cols-4 gap-4 mb-6">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-gray-500">Total Reports</p>
                    <p className="text-3xl font-bold text-blue-600">{reports.length}</p>
                  </div>
                  <FileText className="h-8 w-8 text-blue-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-gray-500">Frameworks</p>
                    <p className="text-3xl font-bold text-purple-600">{frameworks.length}</p>
                  </div>
                  <Shield className="h-8 w-8 text-purple-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-gray-500">Scheduled Reports</p>
                    <p className="text-3xl font-bold text-green-600">{reports.filter((r: ComplianceReport) => r.isScheduled).length}</p>
                  </div>
                  <CheckCircle className="h-8 w-8 text-green-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-gray-500">Manual Reports</p>
                    <p className="text-3xl font-bold text-gray-600">{reports.filter((r: ComplianceReport) => !r.isScheduled).length}</p>
                  </div>
                  <ClipboardCheck className="h-8 w-8 text-gray-500" />
                </div>
              </CardContent>
            </Card>
          </div>

          <Card className="mb-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Shield className="h-5 w-5" />
                Available Compliance Frameworks
              </CardTitle>
              <CardDescription>Click a framework to view controls, or generate a report directly</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
                {frameworks.map((framework: FrameworkTemplate) => (
                  <Card 
                    key={framework.id} 
                    className="hover:border-primary transition-colors"
                    data-testid={`framework-card-${framework.id}`}
                  >
                    <CardContent className="pt-4">
                      <Badge className={frameworkColors[framework.id] || 'bg-gray-500'}>{(framework.id || 'unknown').toUpperCase().replace('_', '-')}</Badge>
                      <h4 className="font-medium mt-2">{framework.name}</h4>
                      <p className="text-xs text-gray-500 mt-1 mb-1">{framework.description}</p>
                      <p className="text-xs text-gray-500 mb-3">{framework.totalControls} controls · v{framework.version}</p>
                      <div className="flex gap-2">
                        <Button
                          size="sm"
                          variant="outline"
                          className="flex-1"
                          onClick={() => setSelectedFramework(framework.id)}
                        >
                          <Search className="h-3 w-3 mr-1" />
                          Controls
                        </Button>
                        <Button
                          size="sm"
                          className="flex-1"
                          onClick={() => generateFromTemplateMutation.mutate({ framework: framework.id })}
                          disabled={generateFromTemplateMutation.isPending}
                        >
                          {generateFromTemplateMutation.isPending ? (
                            <Loader2 className="h-3 w-3 mr-1 animate-spin" />
                          ) : (
                            <Play className="h-3 w-3 mr-1" />
                          )}
                          Generate
                        </Button>
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>
            </CardContent>
          </Card>

          <Card className="mb-6">
            <CardContent className="pt-6">
              <div className="relative">
                <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-gray-500 dark:text-gray-400" />
                <Input
                  placeholder="Search compliance reports..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="pl-10"
                  data-testid="input-search"
                />
              </div>
            </CardContent>
          </Card>

          <Card data-testid="card-reports-list">
            <CardHeader>
              <CardTitle>Compliance Reports ({filteredReports.length})</CardTitle>
              <CardDescription>Scheduled and on-demand compliance assessments</CardDescription>
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin text-gray-400" />
                </div>
              ) : filteredReports.length === 0 ? (
                <div className="text-center py-12 text-gray-500">
                  <FileText className="h-12 w-12 mx-auto mb-4 text-gray-500 dark:text-gray-400" />
                  <p>No compliance reports configured</p>
                  <p className="text-xs mt-1 mb-4">Generate a report from a framework above, or create a custom report</p>
                  <Button className="mt-2" onClick={() => setIsCreateOpen(true)}>
                    <Plus className="h-4 w-4 mr-2" />
                    Create First Report
                  </Button>
                </div>
              ) : (
                <div className="space-y-3">
                  {filteredReports.map((report: ComplianceReport) => (
                    <div
                      key={report.id}
                      className="border rounded-lg p-4 hover:bg-gray-50 dark:hover:bg-gray-800 transition-colors"
                      data-testid={`report-row-${report.id}`}
                    >
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                          <div className="flex items-center gap-2 mb-1">
                            <span className="font-medium text-gray-900 dark:text-white">{report.name}</span>
                            <Badge className={frameworkColors[report.framework] || 'bg-gray-500'}>
                              {report.framework?.toUpperCase().replace('_', '-')}
                            </Badge>
                            {report.scheduleFrequency && <Badge variant="outline">{report.scheduleFrequency}</Badge>}
                            {report.isScheduled && <Badge variant="outline">Scheduled</Badge>}
                          </div>
                          {report.description && (
                            <p className="text-sm text-gray-500 mb-1">{report.description}</p>
                          )}
                          <div className="flex items-center gap-4 text-xs text-gray-500">
                            {report.scheduleFrequency && (
                              <span className="flex items-center gap-1">
                                <Calendar className="h-3 w-3" />
                                Schedule: {report.scheduleFrequency}
                              </span>
                            )}
                            <span>Created: {new Date(report.createdAt).toLocaleDateString()}</span>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => setSelectedReportId(selectedReportId === report.id ? null : report.id)}
                          >
                            <FileText className="h-4 w-4 mr-1" />
                            History
                          </Button>
                          <Button
                            size="sm"
                            onClick={() => generateRunMutation.mutate(report.id)}
                            disabled={generateRunMutation.isPending}
                            data-testid={`btn-generate-${report.id}`}
                          >
                            {generateRunMutation.isPending ? (
                              <Loader2 className="h-4 w-4 mr-1 animate-spin" />
                            ) : (
                              <Play className="h-4 w-4 mr-1" />
                            )}
                            Generate Report
                          </Button>
                        </div>
                      </div>

                      {selectedReportId === report.id && (
                        <div className="mt-4 border-t pt-4">
                          <h4 className="text-sm font-medium mb-3">Report Run History</h4>
                          {reportRuns.length === 0 ? (
                            <p className="text-sm text-gray-500">No report runs yet. Click "Generate Report" to create one.</p>
                          ) : (
                            <div className="space-y-2">
                              {reportRuns.map((run: ComplianceReportRun) => (
                                <div key={run.id} className="flex items-center justify-between border rounded p-3 bg-gray-50 dark:bg-gray-800">
                                  <div className="flex items-center gap-3">
                                    {getStatusBadge(run.status)}
                                    {run.overallScore !== undefined && run.overallScore !== null && (
                                      <div className="flex items-center gap-2">
                                        <Progress value={run.overallScore} className="h-2 w-24" />
                                        <span className={`text-sm font-bold ${getScoreColor(run.overallScore)}`}>
                                          {run.overallScore}%
                                        </span>
                                      </div>
                                    )}
                                  </div>
                                  <div className="flex items-center gap-4 text-xs text-gray-500">
                                    {run.passedControls !== undefined && run.passedControls !== null && (
                                      <span className="flex items-center gap-1">
                                        <CheckCircle className="h-3 w-3 text-green-500" />
                                        {run.passedControls} passed
                                      </span>
                                    )}
                                    {run.failedControls !== undefined && run.failedControls !== null && (
                                      <span className="flex items-center gap-1">
                                        <XCircle className="h-3 w-3 text-red-500" />
                                        {run.failedControls} failed
                                      </span>
                                    )}
                                    {run.partialControls !== undefined && run.partialControls !== null && (
                                      <span className="flex items-center gap-1">
                                        <AlertCircle className="h-3 w-3 text-yellow-500" />
                                        {run.partialControls} partial
                                      </span>
                                    )}
                                    <span>
                                      {run.completedAt 
                                        ? new Date(run.completedAt).toLocaleString()
                                        : new Date(run.createdAt).toLocaleString()
                                      }
                                    </span>
                                  </div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </div>

      <Dialog open={isCreateOpen} onOpenChange={setIsCreateOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>Create Compliance Report</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <Label htmlFor="name">Report Name</Label>
              <Input
                id="name"
                value={formData.name}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                placeholder="e.g., Q4 PCI-DSS Assessment"
                data-testid="input-report-name"
              />
            </div>
            <div>
              <Label>Framework</Label>
              <Select value={formData.framework} onValueChange={(v) => setFormData({ ...formData, framework: v })}>
                <SelectTrigger data-testid="select-framework">
                  <SelectValue placeholder="Select a framework" />
                </SelectTrigger>
                <SelectContent>
                  {frameworks.map((f: FrameworkTemplate) => (
                    <SelectItem key={f.id} value={f.id}>{f.name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div>
              <Label htmlFor="schedule">Schedule Frequency</Label>
              <Select value={formData.scheduleFrequency} onValueChange={(v) => setFormData({ ...formData, scheduleFrequency: v as any })}>
                <SelectTrigger data-testid="select-schedule">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="daily">Daily</SelectItem>
                  <SelectItem value="weekly">Weekly</SelectItem>
                  <SelectItem value="monthly">Monthly</SelectItem>
                  <SelectItem value="quarterly">Quarterly</SelectItem>
                  <SelectItem value="annually">Annually</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center gap-2">
              <Switch
                checked={formData.isScheduled}
                onCheckedChange={(checked) => setFormData({ ...formData, isScheduled: checked })}
                data-testid="switch-enabled"
              />
              <Label>Enable Scheduled Runs</Label>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => {
              setIsCreateOpen(false);
              resetForm();
            }}>
              Cancel
            </Button>
            <Button
              onClick={() => createMutation.mutate({
                name: formData.name,
                framework: formData.framework,
                scheduleFrequency: formData.scheduleFrequency,
                isScheduled: formData.isScheduled
              })}
              disabled={createMutation.isPending || !formData.name || !formData.framework}
              data-testid="btn-save-report"
            >
              {createMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              Create Report
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!selectedFramework} onOpenChange={() => setSelectedFramework(null)}>
        <DialogContent className="max-w-3xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {frameworks.find((f: FrameworkTemplate) => f.id === selectedFramework)?.name} Controls
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            {controlsError && (
              <div className="text-center py-6 text-sm text-muted-foreground">
                Failed to load controls. Please close and try again.
              </div>
            )}
            {frameworkControls.map((control: Control) => (
              <div key={control.controlId} className="border rounded-lg p-4">
                <div className="flex items-start justify-between">
                  <div>
                    <div className="flex items-center gap-2 mb-1">
                      <Badge variant="outline">{control.controlId}</Badge>
                      <span className="font-medium">{control.title}</span>
                      {control.automatedCheck && (
                        <Badge variant="secondary" className="text-xs">Automated</Badge>
                      )}
                    </div>
                    <p className="text-sm text-gray-600 dark:text-gray-400">{control.description}</p>
                    <p className="text-xs text-gray-500 mt-1">Category: {control.category}</p>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
