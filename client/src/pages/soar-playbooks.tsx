import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import { RoleGuard } from "@/components/RoleGuard";
import { 
  Zap, 
  Plus, 
  Play, 
  Pause,
  Settings,
  Clock,
  CheckCircle,
  XCircle,
  AlertTriangle,
  Loader2,
  Trash2,
  Edit,
  Copy,
  History,
  Shield,
  Network,
  Mail,
  Bell,
  Code,
  GitBranch
} from "lucide-react";

interface Playbook {
  id: string;
  name: string;
  description: string;
  category: string;
  triggerType: string;
  triggerConditions: any;
  isEnabled: boolean;
  isTemplate: boolean;
  priority: number;
  estimatedDuration: number;
  requiresApproval: boolean;
  approvalTimeoutMinutes: number;
  tags: string[];
  executionCount: number;
  successCount: number;
  failureCount: number;
  lastExecutedAt: string;
  createdAt: string;
}

interface PlaybookStep {
  id: string;
  stepOrder: number;
  name: string;
  description: string;
  actionType: string;
  actionConfig: any;
  onSuccess: string;
  onFailure: string;
  timeoutSeconds: number;
}

interface Execution {
  id: string;
  playbookId: string;
  triggerSource: string;
  status: string;
  startedAt: string;
  completedAt: string;
  duration: number;
  stepsCompleted: number;
  totalSteps: number;
  stepsFailed: number;
  errorMessage: string;
}

const actionTypes = [
  { value: "block_ip", label: "Block IP Address", icon: Shield },
  { value: "isolate_host", label: "Isolate Host", icon: Network },
  { value: "send_notification", label: "Send Notification", icon: Mail },
  { value: "create_ticket", label: "Create Ticket", icon: Bell },
  { value: "run_script", label: "Run Script", icon: Code },
  { value: "api_call", label: "API Call", icon: GitBranch },
  { value: "query_logs", label: "Query Logs", icon: History },
  { value: "enrichment", label: "Enrichment Lookup", icon: Settings },
  { value: "wait", label: "Wait/Delay", icon: Clock },
  { value: "condition", label: "Conditional Branch", icon: GitBranch },
];

const playbookCategories = [
  { value: "incident_response", label: "Incident Response" },
  { value: "threat_containment", label: "Threat Containment" },
  { value: "investigation", label: "Investigation" },
  { value: "remediation", label: "Remediation" },
  { value: "notification", label: "Notification" },
];

const triggerTypes = [
  { value: "manual", label: "Manual Trigger" },
  { value: "alert_based", label: "Alert-Based" },
  { value: "offense_based", label: "Offense-Based" },
  { value: "scheduled", label: "Scheduled" },
  { value: "threshold", label: "Threshold-Based" },
];

export default function SoarPlaybooksPage() {
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [isEditOpen, setIsEditOpen] = useState(false);
  const [selectedPlaybook, setSelectedPlaybook] = useState<Playbook | null>(null);
  const [editPlaybook, setEditPlaybook] = useState({
    name: "",
    description: "",
    category: "incident_response",
    triggerType: "manual",
    isEnabled: true,
    requiresApproval: false,
    priority: 5,
  });
  const [newPlaybook, setNewPlaybook] = useState({
    name: "",
    description: "",
    category: "incident_response",
    triggerType: "manual",
    isEnabled: true,
    requiresApproval: false,
    priority: 5,
    tags: [] as string[],
  });
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: playbooksData = [] } = useQuery<Playbook[]>({
    queryKey: ["/api/soar/playbooks"],
  });
  const playbooks = Array.isArray(playbooksData) ? playbooksData : [];
  const isLoading = false;

  const { data: executionsData = [] } = useQuery<Execution[]>({
    queryKey: ["/api/soar/executions"],
  });
  const executions = Array.isArray(executionsData) ? executionsData : [];

  const createMutation = useMutation({
    mutationFn: async (data: any) => apiJson("/api/soar/playbooks", "POST", data),
    onSuccess: () => {
      toast({ title: "Playbook Created", description: "New playbook has been created successfully" });
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
      setIsCreateOpen(false);
      setNewPlaybook({ name: "", description: "", category: "incident_response", triggerType: "manual", isEnabled: true, requiresApproval: false, priority: 5, tags: [] });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const executeMutation = useMutation({
    mutationFn: async (playbookId: string) => apiJson(`/api/soar/playbooks/${playbookId}/execute`, "POST", { triggerSource: "manual" }),
    onSuccess: () => {
      toast({ title: "Playbook Triggered", description: "Playbook execution has been started" });
      queryClient.invalidateQueries({ queryKey: ["/api/soar/executions"] });
    },
    onError: (error: any) => {
      toast({ title: "Execution Failed", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const toggleMutation = useMutation({
    mutationFn: async ({ id, isEnabled }: { id: string; isEnabled: boolean }) =>
      apiJson(`/api/soar/playbooks/${id}`, "PATCH", { isEnabled }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error.message || "Failed to toggle playbook", variant: "destructive" });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => apiJson(`/api/soar/playbooks/${id}`, "DELETE"),
    onSuccess: () => {
      toast({ title: "Playbook Deleted" });
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error.message || "Failed to delete playbook", variant: "destructive" });
    },
  });

  const updateMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: typeof editPlaybook }) =>
      apiJson(`/api/soar/playbooks/${id}`, "PATCH", data),
    onSuccess: () => {
      toast({ title: "Playbook Updated", description: "Playbook saved successfully" });
      queryClient.invalidateQueries({ queryKey: ["/api/soar/playbooks"] });
      setIsEditOpen(false);
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const getStatusColor = (status: string) => {
    switch (status) {
      case "completed": return "bg-green-100 text-green-800 dark:bg-green-900/20 dark:text-green-300";
      case "running": return "bg-blue-100 text-blue-800 dark:bg-blue-900/20 dark:text-blue-300";
      case "failed": return "bg-red-100 text-red-800 dark:bg-red-900/20 dark:text-red-300";
      case "waiting_approval": return "bg-yellow-100 text-yellow-800 dark:bg-yellow-900/20 dark:text-yellow-300";
      default: return "bg-gray-100 text-gray-800 dark:bg-gray-900/20 dark:text-gray-300";
    }
  };

  const getCategoryColor = (category: string) => {
    switch (category) {
      case "incident_response": return "bg-red-100 text-red-800";
      case "threat_containment": return "bg-orange-100 text-orange-800";
      case "investigation": return "bg-blue-100 text-blue-800";
      case "remediation": return "bg-green-100 text-green-800";
      case "notification": return "bg-purple-100 text-purple-800";
      default: return "bg-gray-100 text-gray-800";
    }
  };

  const recentExecutions = executions.slice(0, 10);
  const activePlaybooks = playbooks.filter(p => p.isEnabled);
  const totalExecutions = playbooks.reduce((sum, p) => sum + (p.executionCount || 0), 0);
  const successRate = totalExecutions > 0 
    ? Math.round((playbooks.reduce((sum, p) => sum + (p.successCount || 0), 0) / totalExecutions) * 100)
    : 0;

  return (
    <RoleGuard minimum="content_developer" fallback="page">
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
      <SIEMNavigation 
        title="SOAR Playbooks" 
        icon={Zap}
        backTo="/"
      />

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <div className="flex items-center justify-between mb-6">
          <div>
            <h2 className="text-2xl font-bold">Security Orchestration & Automated Response</h2>
            <p className="text-muted-foreground">Create and manage automated response playbooks for security incidents</p>
          </div>
          <Dialog open={isCreateOpen} onOpenChange={setIsCreateOpen}>
            <DialogTrigger asChild>
              <Button>
                <Plus className="h-4 w-4 mr-2" />
                Create Playbook
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-2xl">
              <DialogHeader>
                <DialogTitle>Create New Playbook</DialogTitle>
              </DialogHeader>
              <div className="space-y-4 mt-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Playbook Name</Label>
                    <Input
                      placeholder="e.g., Block Malicious IP"
                      value={newPlaybook.name}
                      onChange={(e) => setNewPlaybook({ ...newPlaybook, name: e.target.value })}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label>Category</Label>
                    <Select value={newPlaybook.category} onValueChange={(v) => setNewPlaybook({ ...newPlaybook, category: v })}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {playbookCategories.map((cat) => (
                          <SelectItem key={cat.value} value={cat.value}>{cat.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <div className="space-y-2">
                  <Label>Description</Label>
                  <Textarea
                    placeholder="Describe what this playbook does..."
                    value={newPlaybook.description}
                    onChange={(e) => setNewPlaybook({ ...newPlaybook, description: e.target.value })}
                  />
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Trigger Type</Label>
                    <Select value={newPlaybook.triggerType} onValueChange={(v) => setNewPlaybook({ ...newPlaybook, triggerType: v })}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {triggerTypes.map((t) => (
                          <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label>Priority (1-10)</Label>
                    <Input
                      type="number"
                      min={1}
                      max={10}
                      value={newPlaybook.priority}
                      onChange={(e) => setNewPlaybook({ ...newPlaybook, priority: parseInt(e.target.value) })}
                    />
                  </div>
                </div>
                <div className="flex items-center space-x-4">
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={newPlaybook.isEnabled}
                      onCheckedChange={(v) => setNewPlaybook({ ...newPlaybook, isEnabled: v })}
                    />
                    <Label>Enabled</Label>
                  </div>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={newPlaybook.requiresApproval}
                      onCheckedChange={(v) => setNewPlaybook({ ...newPlaybook, requiresApproval: v })}
                    />
                    <Label>Require Approval</Label>
                  </div>
                </div>
                <Button
                  onClick={() => createMutation.mutate(newPlaybook)}
                  disabled={!newPlaybook.name || createMutation.isPending}
                  className="w-full"
                >
                  {createMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Plus className="h-4 w-4 mr-2" />}
                  Create Playbook
                </Button>
              </div>
            </DialogContent>
          </Dialog>
        </div>

        {/* Edit Playbook Dialog */}
        <Dialog open={isEditOpen} onOpenChange={setIsEditOpen}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle>Edit Playbook</DialogTitle>
            </DialogHeader>
            <div className="space-y-4 mt-4">
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label>Playbook Name</Label>
                  <Input
                    placeholder="e.g., Block Malicious IP"
                    value={editPlaybook.name}
                    onChange={(e) => setEditPlaybook({ ...editPlaybook, name: e.target.value })}
                  />
                </div>
                <div className="space-y-2">
                  <Label>Category</Label>
                  <Select value={editPlaybook.category} onValueChange={(v) => setEditPlaybook({ ...editPlaybook, category: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {playbookCategories.map((cat) => (
                        <SelectItem key={cat.value} value={cat.value}>{cat.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <div className="space-y-2">
                <Label>Description</Label>
                <Textarea
                  placeholder="Describe what this playbook does..."
                  value={editPlaybook.description}
                  onChange={(e) => setEditPlaybook({ ...editPlaybook, description: e.target.value })}
                />
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label>Trigger Type</Label>
                  <Select value={editPlaybook.triggerType} onValueChange={(v) => setEditPlaybook({ ...editPlaybook, triggerType: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {triggerTypes.map((t) => (
                        <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label>Priority (1-10)</Label>
                  <Input
                    type="number"
                    min={1}
                    max={10}
                    value={editPlaybook.priority}
                    onChange={(e) => setEditPlaybook({ ...editPlaybook, priority: parseInt(e.target.value) })}
                  />
                </div>
              </div>
              <div className="flex items-center space-x-4">
                <div className="flex items-center space-x-2">
                  <Switch
                    checked={editPlaybook.isEnabled}
                    onCheckedChange={(v) => setEditPlaybook({ ...editPlaybook, isEnabled: v })}
                  />
                  <Label>Enabled</Label>
                </div>
                <div className="flex items-center space-x-2">
                  <Switch
                    checked={editPlaybook.requiresApproval}
                    onCheckedChange={(v) => setEditPlaybook({ ...editPlaybook, requiresApproval: v })}
                  />
                  <Label>Require Approval</Label>
                </div>
              </div>
              <Button
                onClick={() => selectedPlaybook && updateMutation.mutate({ id: selectedPlaybook.id, data: editPlaybook })}
                disabled={!editPlaybook.name || updateMutation.isPending}
                className="w-full"
              >
                {updateMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Edit className="h-4 w-4 mr-2" />}
                Save Changes
              </Button>
            </div>
          </DialogContent>
        </Dialog>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <Zap className="h-5 w-5 text-blue-600" />
                <div>
                  <p className="text-2xl font-bold">{playbooks.length}</p>
                  <p className="text-sm text-muted-foreground">Total Playbooks</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <CheckCircle className="h-5 w-5 text-green-600" />
                <div>
                  <p className="text-2xl font-bold">{activePlaybooks.length}</p>
                  <p className="text-sm text-muted-foreground">Active Playbooks</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <Play className="h-5 w-5 text-purple-600" />
                <div>
                  <p className="text-2xl font-bold">{totalExecutions}</p>
                  <p className="text-sm text-muted-foreground">Total Executions</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <CheckCircle className="h-5 w-5 text-green-600" />
                <div>
                  <p className="text-2xl font-bold">{successRate}%</p>
                  <p className="text-sm text-muted-foreground">Success Rate</p>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        <Tabs defaultValue="playbooks" className="space-y-4">
          <TabsList>
            <TabsTrigger value="playbooks">Playbooks</TabsTrigger>
            <TabsTrigger value="executions">Execution History</TabsTrigger>
            <TabsTrigger value="templates">Templates</TabsTrigger>
          </TabsList>

          <TabsContent value="playbooks" className="space-y-4">
            {isLoading ? (
              <div className="flex items-center justify-center p-12">
                <Loader2 className="h-8 w-8 animate-spin" />
              </div>
            ) : playbooks.length === 0 ? (
              <Card>
                <CardContent className="p-12 text-center">
                  <Zap className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
                  <h3 className="text-lg font-medium mb-2">No Playbooks Yet</h3>
                  <p className="text-muted-foreground mb-4">Create your first automated response playbook to get started</p>
                  <Button onClick={() => setIsCreateOpen(true)}>
                    <Plus className="h-4 w-4 mr-2" />
                    Create Playbook
                  </Button>
                </CardContent>
              </Card>
            ) : (
              <div className="grid gap-4">
                {playbooks.filter(p => !p.isTemplate).map((playbook) => (
                  <Card key={playbook.id} className={!playbook.isEnabled ? "opacity-60" : ""}>
                    <CardContent className="p-6">
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                          <div className="flex items-center gap-3 mb-2">
                            <h3 className="text-lg font-semibold">{playbook.name}</h3>
                            <Badge className={getCategoryColor(playbook.category)}>
                              {playbookCategories.find(c => c.value === playbook.category)?.label}
                            </Badge>
                            <Badge variant="outline">
                              {triggerTypes.find(t => t.value === playbook.triggerType)?.label}
                            </Badge>
                            {playbook.requiresApproval && (
                              <Badge variant="secondary">Requires Approval</Badge>
                            )}
                          </div>
                          <p className="text-muted-foreground mb-4">{playbook.description}</p>
                          <div className="flex items-center gap-6 text-sm">
                            <div className="flex items-center gap-1">
                              <Play className="h-4 w-4" />
                              <span>{playbook.executionCount || 0} runs</span>
                            </div>
                            <div className="flex items-center gap-1">
                              <CheckCircle className="h-4 w-4 text-green-600" />
                              <span>{playbook.successCount || 0} success</span>
                            </div>
                            <div className="flex items-center gap-1">
                              <XCircle className="h-4 w-4 text-red-600" />
                              <span>{playbook.failureCount || 0} failed</span>
                            </div>
                            {playbook.lastExecutedAt && (
                              <div className="flex items-center gap-1 text-muted-foreground">
                                <Clock className="h-4 w-4" />
                                <span>Last: {new Date(playbook.lastExecutedAt).toLocaleString()}</span>
                              </div>
                            )}
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <Switch
                            checked={playbook.isEnabled}
                            onCheckedChange={(v) => toggleMutation.mutate({ id: playbook.id, isEnabled: v })}
                          />
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => executeMutation.mutate(playbook.id)}
                            disabled={!playbook.isEnabled || executeMutation.isPending}
                          >
                            <Play className="h-4 w-4 mr-1" />
                            Run
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => {
                              setEditPlaybook({
                                name: playbook.name,
                                description: playbook.description || "",
                                category: playbook.category,
                                triggerType: playbook.triggerType,
                                isEnabled: playbook.isEnabled,
                                requiresApproval: playbook.requiresApproval || false,
                                priority: playbook.priority || 5,
                              });
                              setSelectedPlaybook(playbook);
                              setIsEditOpen(true);
                            }}
                          >
                            <Edit className="h-4 w-4" />
                          </Button>
                          <Button 
                            variant="ghost" 
                            size="sm"
                            onClick={() => deleteMutation.mutate(playbook.id)}
                          >
                            <Trash2 className="h-4 w-4 text-red-600" />
                          </Button>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>
            )}
          </TabsContent>

          <TabsContent value="executions" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle>Recent Executions</CardTitle>
                <CardDescription>Track the status and results of playbook runs</CardDescription>
              </CardHeader>
              <CardContent>
                {recentExecutions.length === 0 ? (
                  <div className="text-center py-8 text-muted-foreground">
                    No executions yet. Run a playbook to see execution history.
                  </div>
                ) : (
                  <div className="space-y-4">
                    {recentExecutions.map((execution) => {
                      const playbook = playbooks.find(p => p.id === execution.playbookId);
                      return (
                        <div key={execution.id} className="flex items-center justify-between p-4 border rounded-lg">
                          <div className="flex items-center gap-4">
                            <div>
                              {execution.status === "completed" && <CheckCircle className="h-6 w-6 text-green-600" />}
                              {execution.status === "running" && <Loader2 className="h-6 w-6 text-blue-600 animate-spin" />}
                              {execution.status === "failed" && <XCircle className="h-6 w-6 text-red-600" />}
                              {execution.status === "waiting_approval" && <AlertTriangle className="h-6 w-6 text-yellow-600" />}
                            </div>
                            <div>
                              <p className="font-medium">{playbook?.name || "Unknown Playbook"}</p>
                              <p className="text-sm text-muted-foreground">
                                {execution.triggerSource} trigger • {new Date(execution.startedAt).toLocaleString()}
                              </p>
                            </div>
                          </div>
                          <div className="flex items-center gap-4">
                            <div className="text-right">
                              <Badge className={getStatusColor(execution.status)}>
                                {execution.status.replace("_", " ")}
                              </Badge>
                              <p className="text-sm text-muted-foreground mt-1">
                                {execution.stepsCompleted}/{execution.totalSteps} steps
                              </p>
                            </div>
                            {execution.duration && (
                              <div className="text-sm text-muted-foreground">
                                {Math.round(execution.duration / 1000)}s
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="templates" className="space-y-4">
            <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
              {[
                { name: "Block Malicious IP", category: "threat_containment", description: "Automatically block IP addresses identified as malicious across firewalls and security controls" },
                { name: "Isolate Compromised Host", category: "incident_response", description: "Quarantine a potentially compromised endpoint from the network" },
                { name: "Phishing Response", category: "incident_response", description: "Analyze reported phishing emails, extract IOCs, and notify affected users" },
                { name: "Ransomware Containment", category: "threat_containment", description: "Rapid response playbook for ransomware detection including isolation and backup verification" },
                { name: "User Account Lockout", category: "remediation", description: "Lock user accounts showing suspicious authentication patterns" },
                { name: "Threat Intelligence Enrichment", category: "investigation", description: "Enrich IOCs with threat intelligence from multiple sources" },
              ].map((template, idx) => (
                <Card key={idx} className="hover:shadow-md transition-shadow cursor-pointer">
                  <CardContent className="p-6">
                    <Badge className={getCategoryColor(template.category)} variant="outline">
                      {playbookCategories.find(c => c.value === template.category)?.label}
                    </Badge>
                    <h3 className="font-semibold mt-3 mb-2">{template.name}</h3>
                    <p className="text-sm text-muted-foreground mb-4">{template.description}</p>
                    <Button variant="outline" size="sm" className="w-full">
                      <Copy className="h-4 w-4 mr-2" />
                      Use Template
                    </Button>
                  </CardContent>
                </Card>
              ))}
            </div>
          </TabsContent>
        </Tabs>
      </div>
    </div>
    </RoleGuard>
  );
}