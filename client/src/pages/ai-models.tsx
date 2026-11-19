import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/hooks/use-toast";
import { useForm } from "react-hook-form";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import type { AiModel, InsertAiModel, AiModelStatus } from "@shared/schema";
import { lazyZodResolver } from "@/lib/lazyZodResolver";

// Loaded when a form first validates (lib/lazyZodResolver).
const loadAiModelSchema = () => import("@shared/schema").then((m) => m.insertAiModelSchema);
import { apiJson } from "@/lib/queryClient";
import { Brain, Plus, Settings, Activity, Clock, Zap, ArrowLeft, Server, CheckCircle, XCircle, AlertTriangle, Check, Trash2 } from "lucide-react";
import { Link } from "wouter";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import ModelRecommendation from "@/components/ModelRecommendation";

const AVAILABLE_CAPABILITIES = [
  { id: "threat_detection", label: "Threat Detection", description: "Identify security threats in logs" },
  { id: "log_analysis", label: "Log Analysis", description: "Parse and analyze security logs" },
  { id: "incident_response", label: "Incident Response", description: "Help with incident triage" },
  { id: "malware_analysis", label: "Malware Analysis", description: "Analyze malware samples" },
  { id: "vulnerability_assessment", label: "Vulnerability Assessment", description: "Identify vulnerabilities" },
  { id: "compliance_checking", label: "Compliance Checking", description: "Check compliance requirements" },
  { id: "correlation_rules", label: "Correlation Rules", description: "Create and evaluate rules" },
  { id: "report_generation", label: "Report Generation", description: "Generate security reports" },
];

const AI_PROVIDERS = [
  { 
    id: "openai", 
    name: "OpenAI",
    endpoint: "https://api.openai.com/v1/chat/completions",
    models: [
      { id: "gpt-4o", name: "GPT-4o (Latest)" },
      { id: "gpt-4o-mini", name: "GPT-4o Mini (Fast & Cheap)" },
      { id: "gpt-4-turbo", name: "GPT-4 Turbo" },
      { id: "gpt-4", name: "GPT-4" },
      { id: "gpt-3.5-turbo", name: "GPT-3.5 Turbo" },
      { id: "o1-mini", name: "O1 Mini (Reasoning)" },
      { id: "o1-preview", name: "O1 Preview (Reasoning)" },
    ]
  },
  { 
    id: "anthropic", 
    name: "Anthropic",
    endpoint: "https://api.anthropic.com/v1/messages",
    models: [
      { id: "claude-sonnet-4-20250514", name: "Claude Sonnet 4 (Latest)" },
      { id: "claude-3-5-sonnet-20241022", name: "Claude 3.5 Sonnet" },
      { id: "claude-3-5-haiku-20241022", name: "Claude 3.5 Haiku (Fast)" },
      { id: "claude-3-opus-20240229", name: "Claude 3 Opus" },
    ]
  },
  { 
    id: "google", 
    name: "Google AI",
    endpoint: "https://generativelanguage.googleapis.com/v1beta/models",
    models: [
      { id: "gemini-1.5-pro", name: "Gemini 1.5 Pro" },
      { id: "gemini-1.5-flash", name: "Gemini 1.5 Flash (Fast)" },
      { id: "gemini-1.0-pro", name: "Gemini 1.0 Pro" },
    ]
  },
  { 
    id: "azure", 
    name: "Azure OpenAI",
    endpoint: "",
    models: [
      { id: "gpt-4o", name: "GPT-4o (Azure)" },
      { id: "gpt-4o-mini", name: "GPT-4o Mini (Azure)" },
      { id: "gpt-4", name: "GPT-4 (Azure)" },
      { id: "gpt-35-turbo", name: "GPT-3.5 Turbo (Azure)" },
    ]
  },
  { 
    id: "local", 
    name: "Local / Self-Hosted",
    endpoint: (typeof window !== 'undefined' && (window as any).__EXSIEM_OLLAMA_URL__) || "http://localhost:11434/api/chat",
    models: [
      { id: "llama3.1:8b", name: "Llama 3.1 8B" },
      { id: "llama3.1:70b", name: "Llama 3.1 70B" },
      { id: "llama3.2:3b", name: "Llama 3.2 3B" },
      { id: "mistral:7b", name: "Mistral 7B" },
      { id: "mixtral:8x7b", name: "Mixtral 8x7B" },
      { id: "codellama:34b", name: "Code Llama 34B" },
    ]
  },
  { 
    id: "custom", 
    name: "Custom API",
    endpoint: "",
    models: []
  },
];

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function AiModelsPage({ embedded = false }: { embedded?: boolean } = {}) {
  const [open, setOpen] = useState(false);
  const [editOpen, setEditOpen] = useState(false);
  const [editingModel, setEditingModel] = useState<AiModel | null>(null);
  const [testingModel, setTestingModel] = useState<string | null>(null);
  const [selectedCapabilities, setSelectedCapabilities] = useState<string[]>(["threat_detection", "log_analysis"]);
  const [editCapabilities, setEditCapabilities] = useState<string[]>([]);
  const [selectedProvider, setSelectedProvider] = useState("openai");
  const [customModelName, setCustomModelName] = useState("");
  // Whether the operator chose "Custom model name…" for the add form.
  //
  // B55-CONFIG-005: the custom-name input used to render on the condition
  // `field.value === ""`, and its own onChange set field.value — so the first
  // keystroke made its render condition false and the input unmounted from
  // under the cursor. Everything typed after that went nowhere, and the model
  // could be saved with a blank identifier. Which input is showing is a mode
  // the operator selected; it cannot also be a function of what they have
  // typed so far.
  const [useCustomModelName, setUseCustomModelName] = useState(false);
  const [editProvider, setEditProvider] = useState("openai");
  const [editCustomModelName, setEditCustomModelName] = useState("");
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const currentProvider = AI_PROVIDERS.find(p => p.id === selectedProvider);
  const editCurrentProvider = AI_PROVIDERS.find(p => p.id === editProvider);

  const { data: models, isLoading, isError: modelsError } = useQuery<AiModel[]>({
    queryKey: ["/api/ai-models"],
  });

  const { data: modelStatuses = [] } = useQuery<AiModelStatus[]>({
    queryKey: ["/api/ai-model-status"],
    refetchInterval: 60_000,
  });

  const form = useForm({
    resolver: lazyZodResolver(loadAiModelSchema),
    defaultValues: {
      name: "",
      displayName: "",
      modelType: "custom_api",
      endpoint: "",
      apiKey: "",
      maxTokens: 4096,
      temperature: 0.7,
      // A model that has never been tested starts OFF (B55-CONFIG-005). The
      // dialog defaulted to enabled, so an operator who left the switch alone
      // — reasonably reading an untouched switch as "not yet on" — created a
      // model that was immediately routable, and an unreachable one then
      // failed every inference sent to it. Enable it after the test passes.
      isEnabled: false,
      priority: 1,
      capabilities: ["threat_detection", "log_analysis"],
      costPerToken: 0,
      description: "",
      headers: {},
      modelPath: "",
      modelSize: "",
      quantization: "",
      gpuLayers: 0,
      contextLength: 4096,
      batchSize: 1,
      deploymentType: "cloud_api",
      healthCheckUrl: "",
      artifactStoragePath: "",
    },
  });

  const createModelMutation = useMutation({
    mutationFn: async (data: any) => {
      return apiJson<AiModel>("/api/ai-models", "POST", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ai-models"] });
      queryClient.invalidateQueries({ queryKey: ["/api/ai-model-status"] });
      toast({
        title: "Success",
        description: "AI model added successfully",
      });
      setOpen(false);
      form.reset();
      setCustomModelName("");
      setUseCustomModelName(false);
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  // Retiring a model configuration (B55-CONFIG-006). The card used to offer a
  // toggle, a test and a configure — so an invalid or superseded model could be
  // created and never removed. Disabling is not retiring: the record stays
  // selectable for task assignment and one accidental toggle away from live.
  const [deletingModel, setDeletingModel] = useState<AiModel | null>(null);
  const deleteModelMutation = useMutation({
    mutationFn: async ({ id, force }: { id: string; force?: boolean }) =>
      apiJson<{ success: boolean; assignmentsRemoved: number }>(
        `/api/ai-models/${id}${force ? "?force=true" : ""}`, "DELETE"),
    onSuccess: (result) => {
      // Everything that lists or routes to a model has to forget it: the list,
      // the status panel, and the task assignments it may have been serving.
      queryClient.invalidateQueries({ queryKey: ["/api/ai-models"] });
      queryClient.invalidateQueries({ queryKey: ["/api/ai-model-status"] });
      queryClient.invalidateQueries({ queryKey: ["/api/siem/ai-task-assignments"] });
      toast({
        title: "Model deleted",
        description: result?.assignmentsRemoved
          ? `Removed the model and ${result.assignmentsRemoved} task assignment(s) that referenced it.`
          : "The model configuration has been removed.",
      });
      setDeletingModel(null);
    },
    onError: (error: any) => {
      // A 409 carries the tasks still pointing at this model — show that
      // sentence rather than a generic failure, so the operator knows what to
      // reassign.
      toast({ title: "Delete failed", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const testModelMutation = useMutation({
    mutationFn: async (modelId: string) => {
      return apiJson<{ success: boolean; message: string }>(`/api/ai-models/${modelId}/test`, "POST", {});
    },
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/ai-model-status"] });
      const detail = data?.testedEndpoint && !data?.success
        ? `${data?.message || 'Unknown'} (tested: ${data.testedEndpoint})`
        : (data?.message || 'Unknown');
      toast({
        title: "Test Completed",
        description: `Model test ${data?.success ? "passed" : "failed"}: ${detail}`,
        variant: data?.success ? "default" : "destructive",
      });
      setTestingModel(null);
    },
    onError: (error: any) => {
      toast({
        title: "Test Failed",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
      setTestingModel(null);
    },
  });

  const toggleModelMutation = useMutation({
    mutationFn: async ({ id, enabled }: { id: string; enabled: boolean }) => {
      return apiJson<AiModel>(`/api/ai-models/${id}`, "PATCH", { isEnabled: enabled });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ai-models"] });
      toast({
        title: "Success",
        description: "Model status updated",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to update model status",
        variant: "destructive",
      });
    },
  });

  const updateModelMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: Partial<InsertAiModel> }) => {
      return apiJson<AiModel>(`/api/ai-models/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ai-models"] });
      queryClient.invalidateQueries({ queryKey: ["/api/ai-model-status"] });
      toast({
        title: "Success",
        description: "AI model updated successfully",
      });
      setEditOpen(false);
      setEditingModel(null);
      editForm.reset();
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const editForm = useForm({
    resolver: lazyZodResolver(loadAiModelSchema),
    defaultValues: {
      name: "",
      displayName: "",
      modelType: "custom_api",
      endpoint: "",
      apiKey: "",
      maxTokens: 4096,
      temperature: 0.7,
      isEnabled: true,
      priority: 1,
      capabilities: ["threat_detection", "log_analysis"],
      costPerToken: 0,
      description: "",
      headers: {},
      modelPath: "",
      modelSize: "",
      quantization: "",
      gpuLayers: 0,
      contextLength: 4096,
      batchSize: 1,
      deploymentType: "cloud_api",
      healthCheckUrl: "",
      artifactStoragePath: "",
    },
  });

  const handleEditModel = (model: AiModel) => {
    setEditingModel(model);
    setEditCapabilities(Array.isArray(model.capabilities) ? model.capabilities.map(String) : []);
    
    // Detect provider from endpoint. Parse the URL so a domain that merely
    // CONTAINS 'localhost' (e.g. https://localhost-decoy.evil.com/api) isn't
    // misclassified as a local model — relevant because the SSRF guard
    // ALLOWS configured local AI endpoints to bypass the private-range
    // block, so the UI label needs to actually mean what it says.
    let detectedProvider = "openai";
    let endpointHostname = "";
    try {
      endpointHostname = model.endpoint ? new URL(model.endpoint).hostname.toLowerCase() : "";
    } catch { /* invalid URL — keep hostname empty */ }
    if (model.endpoint?.includes('anthropic.com')) detectedProvider = "anthropic";
    else if (model.endpoint?.includes('googleapis.com') || model.endpoint?.includes('generativelanguage.googleapis.com')) detectedProvider = "google";
    else if (model.endpoint?.includes('azure.com')) detectedProvider = "azure";
    else if (endpointHostname === 'localhost' || endpointHostname === '127.0.0.1' || endpointHostname === '::1') detectedProvider = "local";
    setEditProvider(detectedProvider);
    setEditCustomModelName("");
    
    editForm.reset({
      name: model.name,
      displayName: model.displayName || "",
      modelType: model.modelType || "custom_api",
      endpoint: model.endpoint || "",
      apiKey: model.apiKey || "",
      maxTokens: model.maxTokens || 4096,
      temperature: model.temperature || 0.7,
      isEnabled: model.isEnabled ?? true,
      priority: model.priority || 1,
      capabilities: Array.isArray(model.capabilities) ? model.capabilities.map(String) : [],
      costPerToken: model.costPerToken || 0,
      description: model.description || "",
      headers: model.headers || {},
      modelPath: model.modelPath || "",
      modelSize: model.modelSize || "",
      quantization: model.quantization || "",
      gpuLayers: model.gpuLayers || 0,
      contextLength: model.contextLength || 4096,
      batchSize: model.batchSize || 1,
      deploymentType: model.deploymentType || "cloud_api",
      healthCheckUrl: model.healthCheckUrl || "",
      artifactStoragePath: model.artifactStoragePath || "",
    });
    setEditOpen(true);
  };

  const onEditSubmit = (data: any) => {
    if (!editingModel) return;
    const provider = AI_PROVIDERS.find(p => p.id === editProvider);
    const providerToModelType: Record<string, string> = {
      openai: "openai", anthropic: "anthropic", google: "google",
      azure: "custom_api", local: "local", custom: "custom_api", // Azure OpenAI is OpenAI-compatible; inference detects Azure from the endpoint (routes.ts isAzure). Emitting "azure" (not in the modelType enum) made creation 400.
    };
    const processedData = {
      ...data,
      modelType: providerToModelType[editProvider] ?? data.modelType ?? "custom_api",
      capabilities: editCapabilities.length > 0
        ? editCapabilities
        : ["threat_detection", "log_analysis"],
      endpoint: data.endpoint || provider?.endpoint || "",
    };
    updateModelMutation.mutate({ id: editingModel.id, data: processedData });
  };

  const toggleEditCapability = (capabilityId: string) => {
    setEditCapabilities(prev => 
      prev.includes(capabilityId)
        ? prev.filter(c => c !== capabilityId)
        : [...prev, capabilityId]
    );
  };

  const getModelStatus = (modelId: string) => {
    return modelStatuses.find(status => status.modelId === modelId);
  };

  const getStatusColor = (status: string) => {
    switch (status) {
      case "active": return "text-green-600";
      case "inactive": return "text-gray-600";
      case "error": return "text-red-600";
      case "testing": return "text-blue-600";
      default: return "text-gray-600";
    }
  };

  const getStatusIcon = (status: string) => {
    switch (status) {
      case "active": return <CheckCircle className="h-4 w-4 text-green-600" />;
      case "inactive": return <XCircle className="h-4 w-4 text-gray-600" />;
      case "error": return <AlertTriangle className="h-4 w-4 text-red-600" />;
      case "testing": return <Activity className="h-4 w-4 text-blue-600 animate-pulse" />;
      default: return <Activity className="h-4 w-4 text-gray-600" />;
    }
  };

  const onSubmit = (data: any) => {
    // Auto-set endpoint and modelType based on provider selection
    const provider = AI_PROVIDERS.find(p => p.id === selectedProvider);
    // Map provider ID to backend modelType enum value
    const providerToModelType: Record<string, string> = {
      openai: "openai", anthropic: "anthropic", google: "google",
      azure: "custom_api", local: "local", custom: "custom_api", // Azure OpenAI is OpenAI-compatible; inference detects Azure from the endpoint (routes.ts isAzure). Emitting "azure" (not in the modelType enum) made creation 400.
    };
    const processedData = {
      ...data,
      modelType: providerToModelType[selectedProvider] ?? data.modelType ?? "custom_api",
      capabilities: selectedCapabilities.length > 0
        ? selectedCapabilities
        : ["threat_detection", "log_analysis"],
      endpoint: data.endpoint || provider?.endpoint || "",
    };
    createModelMutation.mutate(processedData);
  };

  const toggleCapability = (capabilityId: string) => {
    setSelectedCapabilities(prev => 
      prev.includes(capabilityId)
        ? prev.filter(c => c !== capabilityId)
        : [...prev, capabilityId]
    );
  };

  const handleTestModel = (modelId: string) => {
    setTestingModel(modelId);
    testModelMutation.mutate(modelId);
  };

  if (modelsError) {
    return (
      <div className="text-center py-8 text-red-500">
        <p>Failed to load AI models. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return <div className="flex items-center justify-center h-screen">Loading...</div>;
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div>
      <EmbeddableHeader embedded={embedded} 
        title="AI Model Management" 
        icon={Brain}
        backTo="/"
      >
        <Button variant="outline" className="mr-2" data-testid="button-task-assignments" onClick={() => window.location.href = "/ai-task-assignments"}>
          <Settings className="h-4 w-4 mr-2" />
          Task Assignments
        </Button>
        <Dialog open={open} onOpenChange={setOpen}>
          <DialogTrigger asChild>
            <Button>
              <Plus className="h-4 w-4 mr-2" />
              Add Model
            </Button>
          </DialogTrigger>
              <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
                <DialogHeader>
                  <DialogTitle>Add AI Model</DialogTitle>
                  <DialogDescription>
                    Configure a new AI model for threat detection and analysis
                  </DialogDescription>
                </DialogHeader>
                
                <Form {...form}>
                  <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-6">
                    <div className="grid grid-cols-2 gap-4">
                      <div>
                        <Label className="text-sm font-medium">Provider</Label>
                        <Select value={selectedProvider} onValueChange={(value) => {
                          setSelectedProvider(value);
                          const provider = AI_PROVIDERS.find(p => p.id === value);
                          if (provider?.endpoint) {
                            form.setValue('endpoint', provider.endpoint);
                          }
                          setCustomModelName("");
                          setUseCustomModelName(false);
                          form.setValue('name', '');
                          // A local provider is not a cloud deployment. The form
                          // used to submit the cloud_api default whatever the
                          // operator picked, so a local/self-hosted model was
                          // persisted as a cloud deployment (B55-CONFIG-005).
                          form.setValue('deploymentType', value === 'local' ? 'local_server' : 'cloud_api');
                        }}>
                          <SelectTrigger className="mt-2" data-testid="select-provider">
                            <SelectValue placeholder="Select provider" />
                          </SelectTrigger>
                          <SelectContent>
                            {AI_PROVIDERS.map(provider => (
                              <SelectItem key={provider.id} value={provider.id}>
                                {provider.name}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                        <p className="text-sm text-muted-foreground mt-1">AI provider for this model</p>
                      </div>

                      <FormField
                        control={form.control}
                        name="name"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Model Name</FormLabel>
                            {currentProvider && currentProvider.models.length > 0 ? (
                              <Select 
                                value={useCustomModelName ? "__custom__" : (field.value || "")} 
                                onValueChange={(value) => {
                                  if (value === "__custom__") {
                                    setUseCustomModelName(true);
                                    field.onChange(customModelName);
                                  } else {
                                    setUseCustomModelName(false);
                                    field.onChange(value);
                                    setCustomModelName("");
                                  }
                                }}
                              >
                                <FormControl>
                                  <SelectTrigger data-testid="select-model-name">
                                    <SelectValue placeholder="Select a model" />
                                  </SelectTrigger>
                                </FormControl>
                                <SelectContent>
                                  {currentProvider.models.map(model => (
                                    <SelectItem key={model.id} value={model.id}>
                                      {model.name}
                                    </SelectItem>
                                  ))}
                                  <SelectItem value="__custom__">Custom model name...</SelectItem>
                                </SelectContent>
                              </Select>
                            ) : (
                              <FormControl>
                                <Input 
                                  placeholder="Enter model name" 
                                  {...field}
                                  data-testid="input-model-name"
                                />
                              </FormControl>
                            )}
                            {useCustomModelName && currentProvider && currentProvider.models.length > 0 && (
                              <Input 
                                className="mt-2"
                                autoFocus
                                placeholder="Enter custom model name"
                                value={customModelName}
                                onChange={(e) => {
                                  setCustomModelName(e.target.value);
                                  field.onChange(e.target.value);
                                }}
                                data-testid="input-custom-model-name"
                              />
                            )}
                            <FormDescription>
                              The actual model identifier used in API calls
                            </FormDescription>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>

                    <div className="grid grid-cols-2 gap-4">
                      <FormField
                        control={form.control}
                        name="displayName"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Display Name</FormLabel>
                            <FormControl>
                              <Input placeholder="My Security Model" {...field} />
                            </FormControl>
                            <FormDescription>
                              Human-readable name
                            </FormDescription>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>

                    <FormField
                      control={form.control}
                      name="modelType"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Model Type</FormLabel>
                          <FormControl>
                            <Input 
                              placeholder="openai, anthropic, ollama, vllm, custom_api, etc." 
                              {...field} 
                            />
                          </FormControl>
                          <FormDescription>
                            Type of model (e.g., openai, anthropic, ollama, vllm, huggingface)
                          </FormDescription>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <FormField
                      control={form.control}
                      name="endpoint"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>API Endpoint</FormLabel>
                          <FormControl>
                            <Input 
                              placeholder="https://your-gpu-server.com/v1/chat/completions" 
                              {...field} 
                              value={field.value || ""} 
                            />
                          </FormControl>
                          <FormDescription>
                            Full URL to your model API endpoint
                          </FormDescription>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <FormField
                      control={form.control}
                      name="apiKey"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>API Key</FormLabel>
                          <FormControl>
                            <Input 
                              type="password" 
                              placeholder="Bearer token or API key" 
                              {...field} 
                              value={field.value || ""}
                            />
                          </FormControl>
                          <FormDescription>
                            Authentication token for the API
                          </FormDescription>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <div className="grid grid-cols-3 gap-4">
                      <FormField
                        control={form.control}
                        name="maxTokens"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Max Tokens</FormLabel>
                            <FormControl>
                              <NumberInput
                                name={field.name}
                                ref={field.ref}
                                onBlur={field.onBlur}
                                value={field.value}
                                onValueChange={field.onChange}
                                fallback={4096}
                              />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={form.control}
                        name="temperature"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Temperature</FormLabel>
                            <FormControl>
                              <NumberInput
                                step={0.1}
                                min={0}
                                max={2}
                                integer={false}
                                name={field.name}
                                ref={field.ref}
                                onBlur={field.onBlur}
                                value={field.value}
                                onValueChange={field.onChange}
                                fallback={0.7}
                              />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={form.control}
                        name="priority"
                        render={({ field }) => (
                          <FormItem>
                            <FormLabel>Priority</FormLabel>
                            <FormControl>
                              <NumberInput
                                min={1}
                                max={10}
                                name={field.name}
                                ref={field.ref}
                                onBlur={field.onBlur}
                                value={field.value}
                                onValueChange={field.onChange}
                                fallback={1}
                              />
                            </FormControl>
                            <FormDescription>
                              1 = highest priority
                            </FormDescription>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>

                    <FormField
                      control={form.control}
                      name="description"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Description</FormLabel>
                          <FormControl>
                            <Textarea 
                              placeholder="Describe your model's capabilities and use case"
                              {...field} 
                              value={field.value || ""}
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <div className="space-y-2">
                      <Label>Capabilities</Label>
                      <p className="text-sm text-muted-foreground">
                        Select all capabilities this model supports (multiple selections allowed)
                      </p>
                      <div className="grid grid-cols-2 gap-3 mt-2">
                        {AVAILABLE_CAPABILITIES.map((capability) => {
                          const isChecked = selectedCapabilities.includes(capability.id);
                          return (
                            <div 
                              key={capability.id}
                              className={`flex items-start space-x-3 p-3 rounded-lg border cursor-pointer transition-colors ${
                                isChecked 
                                  ? 'border-primary bg-primary/5' 
                                  : 'border-gray-200 dark:border-gray-700 hover:bg-muted/50'
                              }`}
                              onClick={() => toggleCapability(capability.id)}
                              data-testid={`capability-${capability.id}`}
                            >
                              <div className={`h-4 w-4 rounded border flex items-center justify-center shrink-0 mt-0.5 ${
                                isChecked 
                                  ? 'bg-primary border-primary text-primary-foreground' 
                                  : 'border-gray-300 dark:border-gray-600'
                              }`}>
                                {isChecked && <Check className="h-3 w-3" />}
                              </div>
                              <div className="space-y-1">
                                <p className="text-sm font-medium leading-none">{capability.label}</p>
                                <p className="text-xs text-muted-foreground">{capability.description}</p>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>

                    <FormField
                      control={form.control}
                      name="isEnabled"
                      render={({ field }) => (
                        <FormItem className="flex flex-row items-center justify-between rounded-lg border p-4">
                          <div className="space-y-0.5">
                            <FormLabel className="text-base">Enable Model</FormLabel>
                            <FormDescription>
                              Allow this model to process security logs. New models start disabled —
                              add it, run <span className="font-medium">Test</span>, then enable it, so a
                              model that cannot be reached is never routed to.
                            </FormDescription>
                          </div>
                          <FormControl>
                            <Switch
                              checked={Boolean(field.value)}
                              onCheckedChange={field.onChange}
                              aria-label="Enable model"
                            />
                          </FormControl>
                        </FormItem>
                      )}
                    />
                    
                    <DialogFooter>
                      <Button type="submit" disabled={createModelMutation.isPending}>
                        {createModelMutation.isPending ? "Adding..." : "Add Model"}
                      </Button>
                    </DialogFooter>
                  </form>
                </Form>
              </DialogContent>
        </Dialog>
      </EmbeddableHeader>

      {/* Which model should this box run — sized against detected hardware, and
          installable from here. Placed ABOVE the model grid deliberately: on a
          fresh install the grid is empty, and "here is the right model for your
          machine, shall I fetch it" is the answer to the question an empty page
          leaves an operator with. */}
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pt-8">
        <ModelRecommendation />
      </div>

      {/* Models Grid */}
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {models?.map((model) => {
            const status = getModelStatus(model.id);
            return (
              <Card key={model.id} className="hover:shadow-lg transition-shadow">
                <CardHeader>
                  <CardTitle className="flex items-center justify-between">
                    <span className="flex items-center gap-2">
                      <Server className="h-5 w-5" />
                      {model.displayName}
                    </span>
                    <div className="flex items-center gap-2">
                      {status && getStatusIcon(status.status)}
                      <Badge variant="outline" className="text-xs">
                        {model.modelType}
                      </Badge>
                    </div>
                  </CardTitle>
                  <CardDescription>
                    {model.description || "No description provided"}
                  </CardDescription>
                </CardHeader>
                
                <CardContent className="space-y-4">
                  {/* Model Status */}
                  {status && (
                    <div className="grid grid-cols-2 gap-4 text-sm">
                      <div>
                        <p className="text-muted-foreground">Status</p>
                        <p className={`font-medium ${getStatusColor(status.status)}`}>
                          {((status.status || 'unknown').charAt(0).toUpperCase() + (status.status || 'unknown').slice(1))}
                        </p>
                      </div>
                      <div>
                        <p className="text-muted-foreground">Response Time</p>
                        <p className="font-medium">
                          {status.responseTime ? `${status.responseTime}ms` : "N/A"}
                        </p>
                      </div>
                    </div>
                  )}

                  {/* Model Configuration */}
                  <div className="grid grid-cols-2 gap-4 text-sm pt-2 border-t">
                    <div>
                      <p className="text-muted-foreground">Max Tokens</p>
                      <p className="font-medium">{model.maxTokens}</p>
                    </div>
                    <div>
                      <p className="text-muted-foreground">Temperature</p>
                      <p className="font-medium">{model.temperature}</p>
                    </div>
                    <div>
                      <p className="text-muted-foreground">Priority</p>
                      <p className="font-medium">{model.priority}</p>
                    </div>
                    <div>
                      <p className="text-muted-foreground">Cost/Token</p>
                      <p className="font-medium">${model.costPerToken}</p>
                    </div>
                  </div>

                  {/* Capabilities */}
                  {Array.isArray(model.capabilities) && (
                    <div className="pt-2 border-t">
                      <p className="text-sm text-muted-foreground mb-2">Capabilities</p>
                      <div className="flex flex-wrap gap-1">
                        {(model.capabilities as any[]).map((capability) => (
                          <Badge key={String(capability)} variant="secondary" className="text-xs">
                            {String(capability).replace('_', ' ')}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Actions */}
                  <div className="flex items-center justify-between pt-2 border-t">
                    <Switch
                      checked={Boolean(model.isEnabled)}
                      onCheckedChange={(checked) => toggleModelMutation.mutate({ id: model.id, enabled: checked })}
                      aria-label={`${model.isEnabled ? 'Disable' : 'Enable'} ${model.displayName}`}
                    />
                    
                    <div className="flex gap-2">
                      <Button 
                        size="sm" 
                        variant="outline"
                        onClick={() => handleTestModel(model.id)}
                        // Testing a DISABLED model is the whole point of the
                        // order this page now recommends: add, test, then
                        // enable. Gating the test on isEnabled meant the only
                        // way to check a configuration was to make it live
                        // first — which is how an unreachable model ends up
                        // enabled and failing every inference.
                        disabled={testingModel === model.id}
                      >
                        {testingModel === model.id ? (
                          <>
                            <Activity className="h-4 w-4 mr-1 animate-pulse" />
                            Testing...
                          </>
                        ) : (
                          <>
                            <Zap className="h-4 w-4 mr-1" />
                            Test
                          </>
                        )}
                      </Button>
                      
                      <Button 
                        size="sm" 
                        variant="ghost"
                        onClick={() => handleEditModel(model)}
                        data-testid={`button-edit-model-${model.id}`}
                        aria-label={`Configure ${model.displayName}`}
                      >
                        <Settings className="h-4 w-4" />
                      </Button>

                      <Button
                        size="sm"
                        variant="ghost"
                        className="text-red-600 hover:text-red-700 hover:bg-red-50 dark:hover:bg-red-950/40"
                        onClick={() => setDeletingModel(model)}
                        data-testid={`button-delete-model-${model.id}`}
                        aria-label={`Delete ${model.displayName}`}
                      >
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>

        {/* Delete confirmation. Deleting a model is not undoable and can pull
            task assignments with it, so it is confirmed explicitly and names
            what is being removed rather than asking "are you sure?". */}
        <AlertDialog open={deletingModel !== null} onOpenChange={(o) => { if (!o) setDeletingModel(null); }}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Delete {deletingModel?.displayName || deletingModel?.name}?</AlertDialogTitle>
              <AlertDialogDescription>
                This removes the model configuration <span className="font-mono">{deletingModel?.name}</span> permanently.
                It disappears from AI Task Assignments and can no longer be selected for inference.
                If any task is still assigned to it, the delete is refused and tells you which — reassign those first.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={deleteModelMutation.isPending}>Cancel</AlertDialogCancel>
              <AlertDialogAction
                className="bg-red-600 hover:bg-red-700 text-zinc-50"
                data-testid="confirm-delete-model"
                disabled={deleteModelMutation.isPending}
                onClick={(e) => {
                  e.preventDefault(); // keep the dialog open until the request settles
                  if (deletingModel) deleteModelMutation.mutate({ id: deletingModel.id });
                }}
              >
                {deleteModelMutation.isPending ? "Deleting…" : "Delete model"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>

        {/* Edit Model Dialog */}
        <Dialog open={editOpen} onOpenChange={setEditOpen}>
          <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>Edit AI Model</DialogTitle>
              <DialogDescription>
                Update the configuration for {editingModel?.displayName || editingModel?.name}
              </DialogDescription>
            </DialogHeader>
            
            <Form {...editForm}>
              <form onSubmit={editForm.handleSubmit(onEditSubmit)} className="space-y-6">
                <div className="grid grid-cols-2 gap-4">
                  <FormField
                    control={editForm.control}
                    name="name"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>Model Name</FormLabel>
                        <FormControl>
                          <Input placeholder="my-security-model" {...field} data-testid="input-edit-model-name" />
                        </FormControl>
                        <FormDescription>
                          Unique identifier for the model
                        </FormDescription>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                  
                  <FormField
                    control={editForm.control}
                    name="displayName"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>Display Name</FormLabel>
                        <FormControl>
                          <Input placeholder="My Security Model" {...field} data-testid="input-edit-display-name" />
                        </FormControl>
                        <FormDescription>
                          Human-readable name
                        </FormDescription>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                </div>

                <FormField
                  control={editForm.control}
                  name="endpoint"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>API Endpoint</FormLabel>
                      <FormControl>
                        <Input placeholder="https://api.openai.com/v1/chat/completions" {...field} value={field.value ?? ""} data-testid="input-edit-endpoint" />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />

                <FormField
                  control={editForm.control}
                  name="apiKey"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>API Key</FormLabel>
                      <FormControl>
                        <Input type="password" placeholder="sk-..." {...field} value={field.value ?? ""} data-testid="input-edit-api-key" />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />

                <div className="grid grid-cols-2 gap-4">
                  <FormField
                    control={editForm.control}
                    name="maxTokens"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>Max Tokens</FormLabel>
                        <FormControl>
                          <NumberInput
                            name={field.name}
                            ref={field.ref}
                            onBlur={field.onBlur}
                            value={field.value}
                            onValueChange={field.onChange}
                            fallback={4096}
                            data-testid="input-edit-max-tokens"
                          />
                        </FormControl>
                        <FormMessage />
                      </FormItem>
                    )}
                  />

                  <FormField
                    control={editForm.control}
                    name="temperature"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>Temperature</FormLabel>
                        <FormControl>
                          <NumberInput
                            step={0.1}
                            min={0}
                            max={2}
                            integer={false}
                            name={field.name}
                            ref={field.ref}
                            onBlur={field.onBlur}
                            value={field.value}
                            onValueChange={field.onChange}
                            fallback={0.7}
                            data-testid="input-edit-temperature"
                          />
                        </FormControl>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                </div>

                <FormField
                  control={editForm.control}
                  name="description"
                  render={({ field }) => (
                    <FormItem>
                      <FormLabel>Description</FormLabel>
                      <FormControl>
                        <Textarea placeholder="Model description..." {...field} value={field.value ?? ""} data-testid="input-edit-description" />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />

                <div>
                  <Label className="text-sm font-medium">Capabilities</Label>
                  <p className="text-sm text-muted-foreground mb-3">Select the capabilities this model supports</p>
                  <div className="grid grid-cols-2 gap-2">
                    {AVAILABLE_CAPABILITIES.map((capability) => (
                      <div
                        key={capability.id}
                        className={`p-3 rounded-lg border cursor-pointer transition-colors ${
                          editCapabilities.includes(capability.id)
                            ? "border-primary bg-primary/5"
                            : "border-border hover:border-primary/50"
                        }`}
                        onClick={() => toggleEditCapability(capability.id)}
                        data-testid={`checkbox-edit-capability-${capability.id}`}
                      >
                        <div className="flex items-center gap-2">
                          <div className={`w-4 h-4 rounded border flex items-center justify-center ${
                            editCapabilities.includes(capability.id)
                              ? "bg-primary border-primary"
                              : "border-muted-foreground"
                          }`}>
                            {editCapabilities.includes(capability.id) && (
                              <Check className="h-3 w-3 text-primary-foreground" />
                            )}
                          </div>
                          <span className="text-sm font-medium">{capability.label}</span>
                        </div>
                        <p className="text-xs text-muted-foreground mt-1 ml-6">
                          {capability.description}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>

                <DialogFooter>
                  <Button type="button" variant="outline" onClick={() => setEditOpen(false)}>
                    Cancel
                  </Button>
                  <Button type="submit" disabled={updateModelMutation.isPending} data-testid="button-save-model">
                    {updateModelMutation.isPending ? "Saving..." : "Save Changes"}
                  </Button>
                </DialogFooter>
              </form>
            </Form>
          </DialogContent>
        </Dialog>

        {(!models || models.length === 0) && (
          <Card className="text-center py-12">
            <CardContent>
              <Brain className="mx-auto h-12 w-12 text-gray-500 dark:text-gray-400 mb-4" />
              <h3 className="text-lg font-medium text-foreground mb-2">
                No AI Models Configured
              </h3>
              <p className="text-gray-600 dark:text-gray-300 mb-2">
                Add your first AI model to start processing security logs with threat detection.
              </p>
              {/* An operator who already runs Ollama reads the line above as a
                  claim that they have not installed anything. Startup discovery
                  probes THIS host's own ports only, so say what to set when the
                  runtime is somewhere else — it is the difference between a
                  five-second fix and concluding the feature is broken. */}
              <p className="mx-auto mb-6 max-w-xl text-sm text-gray-500 dark:text-gray-400" data-testid="text-empty-discovery-hint">
                Already running Ollama, LM Studio or vLLM? ExSIEM registers local runtimes automatically at
                startup, but it only probes this host's own ports — if yours runs in another container, on
                another machine, or on a non-default port, set <code>OLLAMA_BASE_URL</code> (or{" "}
                <code>LOCAL_AI_ENDPOINTS</code> for a non-Ollama server) to its address and restart.
              </p>
              <Button onClick={() => setOpen(true)}>
                <Plus className="h-4 w-4 mr-2" />
                Add Your First Model
              </Button>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
    </RoleGuard>
  );
}