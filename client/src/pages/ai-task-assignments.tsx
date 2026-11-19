import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import {
  Brain, Plus, Trash2, Edit, ArrowLeft, Settings, Zap,
  Shield, Search, AlertTriangle, FileCode, Target, Activity,
  ChevronDown, ChevronRight, CheckCircle, XCircle, Info
} from "lucide-react";
import { Link } from "wouter";
import { describeModelAvailability } from "@shared/aiHarnessHealth";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { AI_TASK_GUIDE, templatesFor } from "@/lib/aiTaskCatalog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { formatNumber } from "@/lib/clock";

interface TaskType {
  id: string;
  name: string;
  description: string;
  category: string;
}

interface AiModel {
  id: string;
  name: string;
  displayName: string;
  modelType: string;
  isEnabled: boolean;
}

interface TaskAssignment {
  id: string;
  taskType: string;
  modelId: string;
  tenantId: string;
  priority: number;
  isEnabled: boolean;
  systemPrompt: string | null;
  maxTokens: number | null;
  temperature: number | null;
  createdAt: string;
  updatedAt: string;
}

const categoryIcons: Record<string, any> = {
  'Threat Detection': Shield,
  'Rules & Automation': FileCode,
  'Log Processing': Search,
  'Compliance & Assessment': Target,
  'Incident Response': AlertTriangle,
  'Analysis': Activity,
};

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function AiTaskAssignmentsPage({ embedded = false }: { embedded?: boolean } = {}) {
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [editingAssignment, setEditingAssignment] = useState<TaskAssignment | null>(null);
  const [selectedTaskType, setSelectedTaskType] = useState<string>("");
  const [selectedModelId, setSelectedModelId] = useState<string>("");
  const [priority, setPriority] = useState<number>(1);
  const [isEnabled, setIsEnabled] = useState(true);
  const [systemPrompt, setSystemPrompt] = useState<string>("");
  const [maxTokens, setMaxTokens] = useState<number>(4096);
  const [temperature, setTemperature] = useState<number>(0.7);
  const [expandedCategories, setExpandedCategories] = useState<Set<string>>(new Set(['Threat Detection']));
  const [promptMode, setPromptMode] = useState<'template' | 'custom'>('template');
  const [selectedTemplate, setSelectedTemplate] = useState<string>("");
  const [detailsTask, setDetailsTask] = useState<TaskType | null>(null);
  const [testingTask, setTestingTask] = useState<string | null>(null);

  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: taskTypes = [], isLoading: loadingTaskTypes } = useQuery<TaskType[]>({
    queryKey: ["/api/siem/ai-task-types"],
  });

  const { data: models = [], isLoading: loadingModels } = useQuery<AiModel[]>({
    queryKey: ["/api/ai-models"],
  });

  const { data: assignments = [], isLoading: loadingAssignments, isError: assignmentsError } = useQuery<TaskAssignment[]>({
    queryKey: ["/api/siem/ai-task-assignments"],
  });

  const { data: budget } = useQuery<{ limit: number; used: number; period: string; over: boolean; remaining: number }>({
    queryKey: ["/api/siem/ai-token-budget"],
  });
  const [budgetInput, setBudgetInput] = useState<string>("0");
  useEffect(() => {
    if (budget) setBudgetInput(String(budget.limit ?? 0));
  }, [budget]);

  const setBudgetMutation = useMutation({
    mutationFn: async (monthlyTokenLimit: number) =>
      apiJson("/api/siem/ai-token-budget", "PUT", { monthlyTokenLimit }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/ai-token-budget"] });
      toast({ title: "Budget saved", description: "Monthly AI token limit updated." });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || "Failed to save budget", variant: "destructive" });
    },
  });

  const createMutation = useMutation({
    mutationFn: async (data: any) => {
      return apiJson<TaskAssignment>("/api/siem/ai-task-assignments", "POST", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/ai-task-assignments"] });
      toast({ title: "Success", description: "Task assignment created successfully" });
      closeDialog();
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const updateMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: any }) => {
      return apiJson<TaskAssignment>(`/api/siem/ai-task-assignments/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/ai-task-assignments"] });
      toast({ title: "Success", description: "Task assignment updated successfully" });
      closeDialog();
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const testTaskMutation = useMutation({
    mutationFn: async (taskType: string) => {
      return apiJson<{ success: boolean; message: string; modelUsed?: string; latencyMs?: number }>(
        `/api/siem/ai-task-assignments/${taskType}/test`, "POST", {});
    },
    onSuccess: (res) => {
      toast({
        title: res.success ? "Connection OK" : "Test failed",
        description: res.message,
        variant: res.success ? undefined : "destructive",
      });
      setTestingTask(null);
    },
    onError: (error: any) => {
      toast({ title: "Test failed", description: error?.message || "Request failed", variant: "destructive" });
      setTestingTask(null);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/siem/ai-task-assignments/${id}`, "DELETE", {});
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/ai-task-assignments"] });
      toast({ title: "Success", description: "Task assignment deleted" });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const closeDialog = () => {
    setCreateDialogOpen(false);
    setEditingAssignment(null);
    setSelectedTaskType("");
    setSelectedModelId("");
    setPriority(1);
    setIsEnabled(true);
    setSystemPrompt("");
    setMaxTokens(4096);
    setTemperature(0.7);
    setPromptMode('template');
    setSelectedTemplate("");
  };

  const openEditDialog = (assignment: TaskAssignment) => {
    setEditingAssignment(assignment);
    setSelectedTaskType(assignment.taskType);
    setSelectedModelId(assignment.modelId);
    setPriority(assignment.priority);
    setIsEnabled(assignment.isEnabled);
    setSystemPrompt(assignment.systemPrompt || "");
    setMaxTokens(assignment.maxTokens || 4096);
    setTemperature(assignment.temperature || 0.7);
    
    // Check if the existing prompt matches a template
    const templates = templatesFor(assignment.taskType);
    const matchingTemplate = templates.find(t => t.prompt === assignment.systemPrompt);
    if (matchingTemplate) {
      setPromptMode('template');
      setSelectedTemplate(matchingTemplate.name);
    } else if (assignment.systemPrompt) {
      setPromptMode('custom');
      setSelectedTemplate("");
    } else {
      setPromptMode('template');
      setSelectedTemplate("");
    }
    
    setCreateDialogOpen(true);
  };

  const handleSubmit = () => {
    // Get the final prompt based on mode
    let finalPrompt: string | null = null;
    if (promptMode === 'template' && selectedTemplate) {
      const templates = templatesFor(selectedTaskType);
      const template = templates.find(t => t.name === selectedTemplate);
      finalPrompt = template?.prompt || null;
    } else if (promptMode === 'custom' && systemPrompt) {
      finalPrompt = systemPrompt;
    }
    
    const data = {
      taskType: selectedTaskType,
      modelId: selectedModelId,
      priority,
      isEnabled,
      systemPrompt: finalPrompt,
      maxTokens,
      temperature,
    };

    if (editingAssignment) {
      updateMutation.mutate({ id: editingAssignment.id, data });
    } else {
      createMutation.mutate(data);
    }
  };

  const getAssignmentForTask = (taskType: string): TaskAssignment | undefined => {
    return assignments.find(a => a.taskType === taskType);
  };

  const getModelName = (modelId: string): string => {
    const model = models.find(m => m.id === modelId);
    return model?.displayName || model?.name || 'Unknown Model';
  };

  const toggleCategory = (category: string) => {
    const newExpanded = new Set(expandedCategories);
    if (newExpanded.has(category)) {
      newExpanded.delete(category);
    } else {
      newExpanded.add(category);
    }
    setExpandedCategories(newExpanded);
  };

  const groupedTaskTypes = taskTypes.reduce((acc: Record<string, TaskType[]>, task) => {
    if (!acc[task.category]) {
      acc[task.category] = [];
    }
    acc[task.category].push(task);
    return acc;
  }, {});

  const isLoading = loadingTaskTypes || loadingModels || loadingAssignments;
  // One verdict on whether anything can be assigned, shared with the harness
  // banner so the two pages cannot describe the same tenant differently.
  const availability = describeModelAvailability(models);
  const activeDetail = detailsTask ? AI_TASK_GUIDE[detailsTask.id as keyof typeof AI_TASK_GUIDE] : undefined;

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div>
      {!embedded && <SIEMNavigation title="AI Task Assignments" icon={Brain} backTo="/ai-models" />}
      
      <PageContainer wide>
        <div className="flex items-center justify-between mb-8">
          <div className="flex items-center gap-4">
            <Button variant="ghost" size="sm" data-testid="button-back" onClick={() => window.history.back()}>
              <ArrowLeft className="h-4 w-4 mr-2" />
              AI Models
            </Button>
            <div>
              <h1 className="text-3xl font-bold text-foreground flex items-center gap-3">
                <Brain className="h-8 w-8 text-purple-600" />
                AI Task Assignments
              </h1>
              <p className="text-foreground/80 mt-1">
                Assign different AI models to specific security analysis tasks
              </p>
            </div>
          </div>
          <Button onClick={() => setCreateDialogOpen(true)} data-testid="button-create-assignment">
            <Plus className="h-4 w-4 mr-2" />
            New Assignment
          </Button>
        </div>

        {/* The warning used to fire on `models.length === 0` only, so a tenant
            whose models were all DISABLED got no warning at all — and then an
            empty model picker under a "Select a model…" placeholder, with their
            models plainly visible one page over. Both states are a hard stop for
            task assignment; they just need different fixes. */}
        {availability.state !== "ok" && !loadingModels && (
          <Card className="mb-6 border-amber-200 dark:border-amber-800 bg-amber-50 dark:bg-amber-900/20" data-testid="card-no-usable-model">
            <CardContent className="py-4">
              <div className="flex items-center gap-3">
                <AlertTriangle className="h-5 w-5 text-amber-600" />
                <div>
                  <p className="font-medium text-amber-800 dark:text-amber-200">{availability.headline}</p>
                  <p className="text-sm text-amber-600 dark:text-amber-300">
                    {availability.detail}
                    <Link href="/ai-models" className="ml-2 underline">Go to AI Models</Link>
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Monthly token budget */}
        <Card className="mb-6">
          <CardHeader>
            <CardTitle className="text-lg flex items-center gap-2">
              <Zap className="h-5 w-5 text-purple-600" /> Monthly AI Token Budget
            </CardTitle>
            <CardDescription>
              Cap total AI tokens per month for cost control on token-based API plans. When the cap is reached, AI
              calls pause and features fall back to rule-based logic until the next month. 0 = unlimited. An email
              alert is sent to the tenant contact — and to any configured notification channels (Slack, Teams,
              webhook, …) — at 80% and 100% of the limit.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {budget && budget.limit > 0 && (
              <div className="space-y-1">
                <div className="flex justify-between text-sm">
                  <span className="text-muted-foreground">{budget.period} usage</span>
                  <span className={budget.over ? "text-red-600 font-medium" : ""}>
                    {formatNumber(budget.used)} / {formatNumber(budget.limit)} tokens
                  </span>
                </div>
                <div className="h-2 w-full rounded bg-muted overflow-hidden">
                  <div
                    className={`h-full ${budget.over ? "bg-red-500" : "bg-purple-500"}`}
                    style={{ width: `${Math.min(100, (budget.used / budget.limit) * 100)}%` }}
                  />
                </div>
                {budget.over && (
                  <p className="text-xs text-red-600">Budget reached — AI calls are paused until {budget.period} ends.</p>
                )}
              </div>
            )}
            {budget && budget.limit === 0 && (
              <p className="text-sm text-muted-foreground">
                No limit set — AI usage is unlimited.
                {budget.used > 0 ? ` ${formatNumber(budget.used)} tokens used this month.` : ""}
              </p>
            )}
            <div className="flex items-end gap-2">
              <div className="space-y-1">
                <Label htmlFor="token-budget">Monthly token limit (0 = unlimited)</Label>
                <Input
                  id="token-budget"
                  type="number"
                  min={0}
                  step={1000}
                  value={budgetInput}
                  onChange={(e) => setBudgetInput(e.target.value)}
                  className="w-48"
                  data-testid="input-token-budget"
                />
              </div>
              <Button
                onClick={() => setBudgetMutation.mutate(Math.max(0, parseInt(budgetInput) || 0))}
                disabled={setBudgetMutation.isPending}
                data-testid="button-save-token-budget"
              >
                {setBudgetMutation.isPending ? (
                  <Activity className="h-4 w-4 mr-1 animate-spin" />
                ) : (
                  <CheckCircle className="h-4 w-4 mr-1" />
                )}
                Save Budget
              </Button>
            </div>
          </CardContent>
        </Card>

        <div className="grid gap-6">
          {Object.entries(groupedTaskTypes).map(([category, tasks]) => {
            const CategoryIcon = categoryIcons[category] || Activity;
            const isExpanded = expandedCategories.has(category);
            const assignedCount = tasks.filter(t => getAssignmentForTask(t.id)).length;
            
            return (
              <Collapsible key={category} open={isExpanded} onOpenChange={() => toggleCategory(category)}>
                <Card className="overflow-hidden">
                  <CollapsibleTrigger asChild>
                    <CardHeader className="cursor-pointer hover:bg-muted/50 transition-colors">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-3">
                          {isExpanded ? <ChevronDown className="h-5 w-5" /> : <ChevronRight className="h-5 w-5" />}
                          <CategoryIcon className="h-5 w-5 text-purple-600" />
                          <CardTitle className="text-lg">{category}</CardTitle>
                        </div>
                        <div className="flex items-center gap-2">
                          <Badge variant={assignedCount === tasks.length ? "default" : "outline"}>
                            {assignedCount}/{tasks.length} assigned
                          </Badge>
                        </div>
                      </div>
                    </CardHeader>
                  </CollapsibleTrigger>
                  
                  <CollapsibleContent>
                    <CardContent className="pt-0">
                      <div className="space-y-3">
                        {tasks.map((task) => {
                          const assignment = getAssignmentForTask(task.id);
                          
                          return (
                            <div 
                              key={task.id}
                              className="flex items-center justify-between p-4 bg-muted rounded-lg border border-border"
                              data-testid={`task-row-${task.id}`}
                            >
                              <div className="flex-1">
                                <div className="flex items-center gap-2">
                                  <h4 className="font-medium text-foreground">{task.name}</h4>
                                  {assignment?.isEnabled ? (
                                    <CheckCircle className="h-4 w-4 text-green-500" />
                                  ) : assignment ? (
                                    <XCircle className="h-4 w-4 text-red-500" />
                                  ) : null}
                                  <Tooltip>
                                    <TooltipTrigger asChild>
                                      <button
                                        type="button"
                                        onClick={() => setDetailsTask(task)}
                                        className="text-muted-foreground hover:text-purple-600 transition-colors"
                                        aria-label={`What does ${task.name} control?`}
                                        data-testid={`button-task-info-${task.id}`}
                                      >
                                        <Info className="h-4 w-4" />
                                      </button>
                                    </TooltipTrigger>
                                    <TooltipContent className="max-w-xs">
                                      <p className="text-xs">{AI_TASK_GUIDE[task.id as keyof typeof AI_TASK_GUIDE]?.controls || task.description}</p>
                                      <p className="text-[10px] text-muted-foreground mt-1">Click for details</p>
                                    </TooltipContent>
                                  </Tooltip>
                                </div>
                                <p className="text-sm text-muted-foreground">{task.description}</p>
                                
                                {assignment && (
                                  <div className="mt-2 flex items-center gap-4 text-xs text-muted-foreground">
                                    <span className="flex items-center gap-1">
                                      <Brain className="h-3 w-3" />
                                      Model: {getModelName(assignment.modelId)}
                                    </span>
                                    <span>Priority: {assignment.priority}</span>
                                    {assignment.systemPrompt && (
                                      <Badge variant="outline" className="text-xs">Custom Prompt</Badge>
                                    )}
                                  </div>
                                )}
                              </div>
                              
                              <div className="flex items-center gap-2">
                                {assignment ? (
                                  <>
                                    <Button
                                      size="sm"
                                      variant="outline"
                                      onClick={() => { setTestingTask(task.id); testTaskMutation.mutate(task.id); }}
                                      disabled={testingTask === task.id}
                                      title="Send a tiny prompt to this task's assigned model to verify it answers"
                                      data-testid={`button-test-${task.id}`}
                                    >
                                      {testingTask === task.id ? (
                                        <Activity className="h-4 w-4 mr-1 animate-spin" />
                                      ) : (
                                        <Zap className="h-4 w-4 mr-1" />
                                      )}
                                      Test
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="outline"
                                      onClick={() => openEditDialog(assignment)}
                                      data-testid={`button-edit-${task.id}`}
                                    >
                                      <Edit className="h-4 w-4 mr-1" />
                                      Edit
                                    </Button>
                                    <Button 
                                      size="sm" 
                                      variant="ghost"
                                      className="text-red-600 hover:text-red-700"
                                      onClick={() => { if (confirm(`Delete task assignment "${assignment.taskType}"? This cannot be undone.`)) deleteMutation.mutate(assignment.id); }}
                                      aria-label={`Delete task assignment ${task.id}`}
                                      data-testid={`button-delete-${task.id}`}
                                     disabled={deleteMutation.isPending && deleteMutation.variables === assignment.id}>
                                      <Trash2 className="h-4 w-4" />
                                    </Button>
                                  </>
                                ) : (
                                  <Button 
                                    size="sm" 
                                    variant="outline"
                                    onClick={() => {
                                      setSelectedTaskType(task.id);
                                      setCreateDialogOpen(true);
                                    }}
                                    disabled={models.length === 0}
                                    data-testid={`button-assign-${task.id}`}
                                  >
                                    <Plus className="h-4 w-4 mr-1" />
                                    Assign Model
                                  </Button>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </CardContent>
                  </CollapsibleContent>
                </Card>
              </Collapsible>
            );
          })}
        </div>

        {assignmentsError && (
          <div className="flex items-center justify-center py-12 text-red-500">
            <AlertTriangle className="h-8 w-8 mr-2" />
            Failed to load task assignments.
          </div>
        )}

        {isLoading && (
          <div className="flex items-center justify-center py-12">
            <Activity className="h-8 w-8 animate-spin text-purple-600" />
          </div>
        )}
      </PageContainer>

      <Dialog open={createDialogOpen} onOpenChange={(open) => !open && closeDialog()}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {editingAssignment ? 'Edit Task Assignment' : 'Create Task Assignment'}
            </DialogTitle>
            <DialogDescription>
              Assign an AI model to a specific security analysis task with custom configuration
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-6 py-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label>Task Type</Label>
                <Select 
                  value={selectedTaskType} 
                  onValueChange={setSelectedTaskType}
                  disabled={!!editingAssignment}
                >
                  <SelectTrigger data-testid="select-task-type">
                    <SelectValue placeholder="Select a task..." />
                  </SelectTrigger>
                  <SelectContent>
                    {taskTypes.map((task) => (
                      <SelectItem key={task.id} value={task.id}>
                        {task.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-2">
                <Label>AI Model</Label>
                <Select value={selectedModelId} onValueChange={setSelectedModelId}>
                  <SelectTrigger data-testid="select-model">
                    <SelectValue placeholder="Select a model..." />
                  </SelectTrigger>
                  <SelectContent>
                    {/* An empty dropdown is not an answer. Say which of the two
                        reasons it is empty for, here, where the operator is. */}
                    {availability.state !== "ok" ? (
                      <div className="px-3 py-3 text-sm text-muted-foreground" data-testid="text-no-assignable-model">
                        {availability.headline} — {availability.detail}
                      </div>
                    ) : models.filter(m => m.isEnabled).map((model) => (
                      <SelectItem key={model.id} value={model.id}>
                        {model.displayName || model.name} ({model.modelType})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-3">
              <div className="space-y-2">
                <Label>Priority (1-10)</Label>
                <NumberInput
                  min={1}
                  max={10}
                  value={priority}
                  onValueChange={setPriority}
                  fallback={1}
                  data-testid="input-priority"
                />
                <p className="text-xs text-muted-foreground">Higher priority models are used first</p>
              </div>

              <div className="space-y-2">
                <Label>Max Tokens</Label>
                <NumberInput
                  min={100}
                  max={128000}
                  value={maxTokens}
                  onValueChange={setMaxTokens}
                  fallback={4096}
                  data-testid="input-max-tokens"
                />
              </div>

              <div className="space-y-2">
                <Label>Temperature</Label>
                <NumberInput
                  min={0}
                  max={2}
                  step={0.1}
                  integer={false}
                  value={temperature}
                  onValueChange={setTemperature}
                  fallback={0.7}
                  data-testid="input-temperature"
                />
              </div>
            </div>

            <div className="flex items-center gap-2">
              <Switch
                checked={isEnabled}
                onCheckedChange={setIsEnabled}
                data-testid="switch-enabled"
              />
              <Label>Enable this assignment</Label>
            </div>

            <div className="space-y-4">
              <div className="space-y-2">
                <Label>System Prompt</Label>
                <div className="flex gap-4">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="radio"
                      name="promptMode"
                      checked={promptMode === 'template'}
                      onChange={() => setPromptMode('template')}
                      className="w-4 h-4"
                    />
                    <span className="text-sm">Use Template</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="radio"
                      name="promptMode"
                      checked={promptMode === 'custom'}
                      onChange={() => setPromptMode('custom')}
                      className="w-4 h-4"
                    />
                    <span className="text-sm">Custom Prompt</span>
                  </label>
                </div>
              </div>

              {promptMode === 'template' && (
                <div className="space-y-2">
                  <Label>Select Prompt Template</Label>
                  <Select 
                    value={selectedTemplate} 
                    onValueChange={(value) => {
                      setSelectedTemplate(value);
                      const templates = templatesFor(selectedTaskType);
                      const template = templates.find(t => t.name === value);
                      if (template) {
                        setSystemPrompt(template.prompt);
                      }
                    }}
                  >
                    <SelectTrigger data-testid="select-prompt-template">
                      <SelectValue placeholder="Select a template..." />
                    </SelectTrigger>
                    <SelectContent>
                      {(templatesFor(selectedTaskType)).map((template) => (
                        <SelectItem key={template.name} value={template.name}>
                          {template.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {/* Every task type has templates now, so the old "none
                      available for this task" line can no longer be true. What
                      an admin does need at this moment is what the prompt IS:
                      a prefix in front of the platform's own contract, not the
                      whole instruction. */}
                  <p className="text-xs text-muted-foreground" data-testid="text-prompt-is-a-prefix">
                    This prompt is sent <span className="font-medium">before</span> the platform's own instructions for
                    the task — it sets standards, it does not define the output format.
                  </p>
                  {selectedTemplate && (
                    <div className="mt-2 p-3 bg-muted rounded-lg border">
                      <Label className="text-xs text-muted-foreground mb-1 block">Preview:</Label>
                      <p className="text-sm text-foreground/80 whitespace-pre-wrap max-h-32 overflow-y-auto">
                        {templatesFor(selectedTaskType).find(t => t.name === selectedTemplate)?.prompt}
                      </p>
                    </div>
                  )}
                </div>
              )}

              {promptMode === 'custom' && (
                <div className="space-y-2">
                  <Label>Custom System Prompt</Label>
                  <Textarea
                    value={systemPrompt}
                    onChange={(e) => setSystemPrompt(e.target.value)}
                    placeholder="Enter your custom system prompt for this task..."
                    rows={8}
                    data-testid="textarea-system-prompt"
                  />
                  <p className="text-xs text-muted-foreground">
                    Define how the AI should behave for this specific task. Be specific about the expected output format, analysis depth, and any special considerations.
                  </p>
                </div>
              )}
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={closeDialog} data-testid="button-cancel">
              Cancel
            </Button>
            <Button 
              onClick={handleSubmit}
              disabled={!selectedTaskType || !selectedModelId || createMutation.isPending || updateMutation.isPending}
              data-testid="button-submit"
            >
              {createMutation.isPending || updateMutation.isPending ? (
                <>
                  <Activity className="h-4 w-4 mr-2 animate-spin" />
                  Saving...
                </>
              ) : (
                <>
                  <Zap className="h-4 w-4 mr-2" />
                  {editingAssignment ? 'Update Assignment' : 'Create Assignment'}
                </>
              )}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* What-it-controls details popup */}
      <Dialog open={!!detailsTask} onOpenChange={(open) => !open && setDetailsTask(null)}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Info className="h-5 w-5 text-purple-600" />
              {detailsTask?.name}
            </DialogTitle>
            {activeDetail?.phase && (
              <Badge variant="outline" className="w-fit mt-1">{activeDetail.phase}</Badge>
            )}
            <DialogDescription className="pt-2">
              {activeDetail?.controls || detailsTask?.description}
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-3 text-sm">
            <p className="text-foreground/80">
              {activeDetail?.details || "Controls which AI model handles this task."}
            </p>
            {activeDetail?.unassigned && (
              <div className="rounded-md bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800 p-3">
                <p className="text-xs font-medium text-amber-800 dark:text-amber-200">If no model is assigned</p>
                <p className="text-xs text-amber-700 dark:text-amber-300 mt-1">The task still runs, on the tenant's default model — any enabled model, local first, within the caller's model restrictions. Only when no model is enabled at all:</p>
                <p className="text-xs text-amber-700 dark:text-amber-300 mt-1">{activeDetail.unassigned}</p>
              </div>
            )}
            {/* An assignment on an unrouted task saves and passes its health
                test and is then never called. Silence here reads as "this is
                working", which is the one thing it is not. */}
            {activeDetail && !activeDetail.routed && (
              <div className="rounded-md bg-muted border p-3" data-testid="notice-task-not-routed">
                <p className="text-xs font-medium">Nothing requests this task yet</p>
                <p className="text-xs text-muted-foreground mt-1">
                  An assignment here saves and passes its health test, but no code path currently asks for this task
                  type, so the model will not be called. Assign it if you want it ready — just know it is not live.
                </p>
              </div>
            )}
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setDetailsTask(null)} data-testid="button-close-task-details">
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
    </RoleGuard>
  );
}
