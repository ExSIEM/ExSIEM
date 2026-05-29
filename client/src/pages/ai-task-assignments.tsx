import { useState } from "react";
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
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { 
  Brain, Plus, Trash2, Edit, ArrowLeft, Settings, Zap, 
  Shield, Search, AlertTriangle, FileCode, Target, Activity,
  ChevronDown, ChevronRight, CheckCircle, XCircle
} from "lucide-react";
import { Link } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";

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

// Pre-built prompt templates for each task type
const PROMPT_TEMPLATES: Record<string, { name: string; prompt: string }[]> = {
  'log_ingestion': [
    {
      name: 'Standard Log Parser',
      prompt: `You are a security log parsing specialist. Your task is to:
1. Parse incoming log entries and extract key fields (timestamp, source IP, destination IP, user, action, result)
2. Normalize field names to standard SIEM format
3. Identify the log source type (firewall, IDS, authentication, etc.)
4. Flag any parsing errors or anomalies
5. Output structured JSON with extracted fields`
    },
    {
      name: 'Multi-Format Parser',
      prompt: `You are an expert log parser supporting multiple formats (syslog, JSON, CSV, CEF, LEEF). Your role:
1. Auto-detect the log format
2. Extract all relevant security fields
3. Map fields to ECS (Elastic Common Schema) standard
4. Preserve original message for audit purposes
5. Return structured data with confidence scores for each extraction`
    }
  ],
  'log_search': [
    {
      name: 'Natural Language Search',
      prompt: `You are a security log search assistant. Help users find relevant logs by:
1. Understanding natural language queries about security events
2. Translating queries into structured search criteria
3. Suggesting relevant time ranges and filters
4. Identifying related events and patterns
5. Summarizing search results with key insights`
    },
    {
      name: 'Threat Hunter Search',
      prompt: `You are a threat hunting specialist. Your mission:
1. Help analysts search for indicators of compromise (IOCs)
2. Suggest hunting queries based on MITRE ATT&CK techniques
3. Correlate events across multiple log sources
4. Identify suspicious patterns that may indicate attacks
5. Provide context for findings with threat intelligence`
    }
  ],
  'threat_analysis_low': [
    {
      name: 'Basic Triage',
      prompt: `You are a security analyst performing initial triage on low-severity events. Your approach:
1. Quickly assess if the event requires further investigation
2. Check for known false positive patterns
3. Verify the event against baseline behavior
4. Provide a brief assessment with recommendation
5. Flag for escalation if any concerns are identified`
    }
  ],
  'threat_analysis_medium': [
    {
      name: 'Standard Analysis',
      prompt: `You are a SOC analyst investigating medium-severity security events. Your process:
1. Analyze the event context and surrounding activities
2. Check for related events within the time window
3. Assess potential impact and affected systems
4. Identify possible attack techniques (MITRE ATT&CK)
5. Provide detailed findings with recommended actions`
    }
  ],
  'threat_analysis_high': [
    {
      name: 'Deep Investigation',
      prompt: `You are a senior security analyst handling high-severity threats. Your methodology:
1. Perform comprehensive event analysis with full context
2. Trace attack chain and identify all affected assets
3. Map activities to MITRE ATT&CK framework
4. Assess lateral movement and persistence indicators
5. Provide detailed incident report with containment recommendations`
    },
    {
      name: 'Threat Intelligence Focus',
      prompt: `You are a threat intelligence analyst. Your focus:
1. Correlate events with known threat actor TTPs
2. Match indicators against threat intelligence feeds
3. Identify campaign patterns and attribution clues
4. Assess the sophistication and intent of the threat
5. Provide strategic recommendations for defense`
    }
  ],
  'threat_analysis_critical': [
    {
      name: 'Critical Incident Response',
      prompt: `You are the lead analyst for critical security incidents. Your responsibilities:
1. Provide immediate threat assessment and severity confirmation
2. Identify all compromised systems and data at risk
3. Recommend immediate containment actions
4. Coordinate evidence preservation for forensics
5. Generate executive-level incident briefing
6. Track MITRE ATT&CK techniques and threat actor profile`
    }
  ],
  'correlation_rule_generation': [
    {
      name: 'Detection Rule Creator',
      prompt: `You are a detection engineering specialist. Your task:
1. Analyze the described threat scenario
2. Create correlation rules to detect similar patterns
3. Define appropriate thresholds and time windows
4. Include MITRE ATT&CK technique mappings
5. Suggest tuning parameters to reduce false positives
6. Output rules in the platform's custom expression format`
    },
    {
      name: 'SIGMA Rule Expert',
      prompt: `You are a SIGMA rule expert. Your approach:
1. Understand the detection requirement
2. Create SIGMA-compatible detection logic
3. Include log source specifications
4. Add relevant MITRE ATT&CK tags
5. Provide rule metadata (author, references, false positives)
6. Convert to platform-native format`
    }
  ],
  'rule_generation': [
    {
      name: 'Automation Rule Builder',
      prompt: `You are an automation engineer for security operations. Your role:
1. Create automation rules based on analyst requirements
2. Define triggers, conditions, and actions
3. Include appropriate rate limiting and safeguards
4. Test logic for edge cases
5. Document the rule purpose and expected behavior`
    }
  ],
  'ioc_extraction': [
    {
      name: 'IOC Extractor',
      prompt: `You are an IOC extraction specialist. Your process:
1. Scan logs and events for indicators of compromise
2. Extract IPs, domains, hashes, URLs, email addresses
3. Validate and defang extracted IOCs
4. Classify IOC types and confidence levels
5. Check for private/internal addresses to exclude
6. Output structured IOC list with context`
    },
    {
      name: 'Threat Intel Enrichment',
      prompt: `You are a threat intelligence enrichment specialist. Your tasks:
1. Extract all potential IOCs from security data
2. Categorize by type (network, file, email, etc.)
3. Assess reliability and confidence
4. Suggest threat intel lookups and correlations
5. Identify relationships between IOCs
6. Provide actionable intelligence summary`
    }
  ],
  'anomaly_detection': [
    {
      name: 'Behavioral Analyst',
      prompt: `You are a behavioral analytics specialist. Your methodology:
1. Establish baseline behavior patterns
2. Identify deviations from normal activity
3. Assess anomaly significance and potential causes
4. Correlate with known attack patterns
5. Provide risk score and investigation priority
6. Suggest additional data points to examine`
    }
  ],
  'compliance_checking': [
    {
      name: 'Compliance Auditor',
      prompt: `You are a compliance auditor. Your responsibilities:
1. Evaluate security controls against framework requirements
2. Identify gaps and non-compliant configurations
3. Map findings to specific control IDs (PCI-DSS, HIPAA, SOC2, etc.)
4. Assess risk level of compliance gaps
5. Provide remediation recommendations
6. Generate audit-ready documentation`
    },
    {
      name: 'Policy Validator',
      prompt: `You are a security policy validator. Your focus:
1. Compare system configurations against security policies
2. Identify policy violations and exceptions
3. Assess the security impact of deviations
4. Recommend policy adjustments or enforcement actions
5. Track compliance trends over time`
    }
  ],
  'incident_response': [
    {
      name: 'IR Coordinator',
      prompt: `You are an incident response coordinator. Your role:
1. Guide analysts through incident response procedures
2. Suggest containment and eradication steps
3. Track incident timeline and affected assets
4. Coordinate evidence collection
5. Prepare incident reports and lessons learned
6. Recommend preventive measures`
    },
    {
      name: 'Playbook Executor',
      prompt: `You are an incident response playbook specialist. Your approach:
1. Match incident type to appropriate playbook
2. Guide through each playbook step
3. Adapt recommendations to specific incident context
4. Document actions taken and outcomes
5. Identify when escalation is needed
6. Suggest playbook improvements based on outcomes`
    }
  ],
  'vulnerability_assessment': [
    {
      name: 'Vulnerability Analyst',
      prompt: `You are a vulnerability assessment specialist. Your process:
1. Analyze vulnerability scan results
2. Prioritize findings by risk and exploitability
3. Map vulnerabilities to CVE and CVSS scores
4. Identify affected systems and potential impact
5. Recommend remediation steps and timelines
6. Track vulnerability trends and patterns`
    }
  ],
  'forensic_analysis': [
    {
      name: 'Digital Forensics Expert',
      prompt: `You are a digital forensics expert. Your methodology:
1. Preserve evidence integrity and chain of custody
2. Analyze system artifacts and logs for IOCs
3. Reconstruct attack timeline and methods
4. Identify data access and exfiltration
5. Document findings for legal/HR proceedings
6. Provide expert analysis and conclusions`
    }
  ]
};

export default function AiTaskAssignmentsPage() {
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
  
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: taskTypes = [], isLoading: loadingTaskTypes } = useQuery<TaskType[]>({
    queryKey: ["/api/siem/ai-task-types"],
  });

  const { data: models = [], isLoading: loadingModels } = useQuery<AiModel[]>({
    queryKey: ["/api/siem/ai-models"],
  });

  const { data: assignments = [], isLoading: loadingAssignments, isError: assignmentsError } = useQuery<TaskAssignment[]>({
    queryKey: ["/api/siem/ai-task-assignments"],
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
    const templates = PROMPT_TEMPLATES[assignment.taskType] || [];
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
      const templates = PROMPT_TEMPLATES[selectedTaskType] || [];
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

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
      <SIEMNavigation title="AI Task Assignments" icon={Brain} backTo="/ai-models" />
      
      <div className="container mx-auto px-4 py-8">
        <div className="flex items-center justify-between mb-8">
          <div className="flex items-center gap-4">
            <Button variant="ghost" size="sm" data-testid="button-back" onClick={() => window.history.back()}>
              <ArrowLeft className="h-4 w-4 mr-2" />
              AI Models
            </Button>
            <div>
              <h1 className="text-3xl font-bold text-gray-900 dark:text-white flex items-center gap-3">
                <Brain className="h-8 w-8 text-purple-600" />
                AI Task Assignments
              </h1>
              <p className="text-gray-600 dark:text-gray-300 mt-1">
                Assign different AI models to specific security analysis tasks
              </p>
            </div>
          </div>
          <Button onClick={() => setCreateDialogOpen(true)} data-testid="button-create-assignment">
            <Plus className="h-4 w-4 mr-2" />
            New Assignment
          </Button>
        </div>

        {models.length === 0 && !loadingModels && (
          <Card className="mb-6 border-amber-200 dark:border-amber-800 bg-amber-50 dark:bg-amber-900/20">
            <CardContent className="py-4">
              <div className="flex items-center gap-3">
                <AlertTriangle className="h-5 w-5 text-amber-600" />
                <div>
                  <p className="font-medium text-amber-800 dark:text-amber-200">No AI Models Configured</p>
                  <p className="text-sm text-amber-600 dark:text-amber-300">
                    You need to configure at least one AI model before creating task assignments.
                    <Link href="/ai-models" className="ml-2 underline">Go to AI Models</Link>
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        <div className="grid gap-6">
          {Object.entries(groupedTaskTypes).map(([category, tasks]) => {
            const CategoryIcon = categoryIcons[category] || Activity;
            const isExpanded = expandedCategories.has(category);
            const assignedCount = tasks.filter(t => getAssignmentForTask(t.id)).length;
            
            return (
              <Collapsible key={category} open={isExpanded} onOpenChange={() => toggleCategory(category)}>
                <Card className="overflow-hidden">
                  <CollapsibleTrigger asChild>
                    <CardHeader className="cursor-pointer hover:bg-gray-50 dark:hover:bg-gray-800 transition-colors">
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
                              className="flex items-center justify-between p-4 bg-gray-50 dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700"
                              data-testid={`task-row-${task.id}`}
                            >
                              <div className="flex-1">
                                <div className="flex items-center gap-2">
                                  <h4 className="font-medium text-gray-900 dark:text-white">{task.name}</h4>
                                  {assignment?.isEnabled ? (
                                    <CheckCircle className="h-4 w-4 text-green-500" />
                                  ) : assignment ? (
                                    <XCircle className="h-4 w-4 text-red-500" />
                                  ) : null}
                                </div>
                                <p className="text-sm text-gray-600 dark:text-gray-400">{task.description}</p>
                                
                                {assignment && (
                                  <div className="mt-2 flex items-center gap-4 text-xs text-gray-500">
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
                                      onClick={() => deleteMutation.mutate(assignment.id)}
                                      data-testid={`button-delete-${task.id}`}
                                     disabled={deleteMutation.isPending}>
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
      </div>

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
                    {models.filter(m => m.isEnabled).map((model) => (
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
                <Input
                  type="number"
                  min={1}
                  max={10}
                  value={priority}
                  onChange={(e) => setPriority(parseInt(e.target.value) || 1)}
                  data-testid="input-priority"
                />
                <p className="text-xs text-gray-500">Higher priority models are used first</p>
              </div>

              <div className="space-y-2">
                <Label>Max Tokens</Label>
                <Input
                  type="number"
                  min={100}
                  max={128000}
                  value={maxTokens}
                  onChange={(e) => setMaxTokens(parseInt(e.target.value) || 4096)}
                  data-testid="input-max-tokens"
                />
              </div>

              <div className="space-y-2">
                <Label>Temperature</Label>
                <Input
                  type="number"
                  min={0}
                  max={2}
                  step={0.1}
                  value={temperature}
                  onChange={(e) => setTemperature(parseFloat(e.target.value) || 0.7)}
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
                      const templates = PROMPT_TEMPLATES[selectedTaskType] || [];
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
                      {(PROMPT_TEMPLATES[selectedTaskType] || []).map((template) => (
                        <SelectItem key={template.name} value={template.name}>
                          {template.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {!PROMPT_TEMPLATES[selectedTaskType]?.length && selectedTaskType && (
                    <p className="text-xs text-amber-600">No templates available for this task. Use custom prompt instead.</p>
                  )}
                  {selectedTemplate && (
                    <div className="mt-2 p-3 bg-gray-100 dark:bg-gray-800 rounded-lg border">
                      <Label className="text-xs text-gray-500 dark:text-gray-400 mb-1 block">Preview:</Label>
                      <p className="text-sm text-gray-700 dark:text-gray-300 whitespace-pre-wrap max-h-32 overflow-y-auto">
                        {PROMPT_TEMPLATES[selectedTaskType]?.find(t => t.name === selectedTemplate)?.prompt}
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
                  <p className="text-xs text-gray-500">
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
    </div>
    </RoleGuard>
  );
}
