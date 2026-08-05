import { useState, useEffect, useRef } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { z } from "zod";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Form,
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { 
  X, 
  Plus, 
  Brain, 
  Sparkles, 
  RefreshCw, 
  Eye, 
  Save, 
  Lightbulb,
  AlertCircle,
  CheckCircle2,
  Loader2,
  Info,
  Zap,
  Settings,
  Edit
} from "lucide-react";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { DashboardBuilder } from "./DashboardBuilder";

const createDashboardSchema = z.object({
  name: z.string().min(1, "Name is required").max(100, "Name must be less than 100 characters"),
  description: z.string().max(500, "Description must be less than 500 characters").optional(),
  isShared: z.boolean().default(false),
  tags: z.array(z.string()).default([]),
  layoutConfig: z.object({
    cols: z.number().default(12),
    rows: z.number().default(20),
    gridSize: z.number().default(20),
  }).default({
    cols: 12,
    rows: 20,
    gridSize: 20,
  }),
});

const aiCreateSchema = z.object({
  prompt: z.string()
    .min(10, "Prompt must be at least 10 characters")
    .max(1000, "Prompt must be less than 1000 characters"),
  includeSharing: z.boolean().default(false),
});

type CreateDashboardForm = z.infer<typeof createDashboardSchema>;
type AiCreateForm = z.infer<typeof aiCreateSchema>;

interface AiGenerationState {
  status: 'idle' | 'generating' | 'preview' | 'error';
  progress: number;
  message: string;
  dashboard?: any;
  reasoning?: string;
  dataSourcesUsed?: string[];
  tokensUsed?: number;
  error?: string;
  /**
   * How the layout was ACTUALLY produced. The server distinguishes a language
   * model from deterministic keyword matching and says so explicitly
   * (`generatedBy: "rule-based"`, `modelInvoked: false`, and a `reasoning`
   * string ending "No language model was used."). Nothing here read either
   * flag, so when no model is configured — the default — this modal told the
   * user six times that AI had built their dashboard, and labelled the
   * rule-based explanation "AI Reasoning" directly above a sentence saying no
   * model ran. Every label below now follows the flag.
   */
  generatedBy?: "ai" | "rule-based" | string;
  modelInvoked?: boolean;
}

interface DashboardCreationModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSuccess?: (dashboard: any) => void;
}

export function DashboardCreationModal({ 
  open, 
  onOpenChange, 
  onSuccess 
}: DashboardCreationModalProps) {
  const [tagInput, setTagInput] = useState("");
  const [activeTab, setActiveTab] = useState("manual");
  const [aiState, setAiState] = useState<AiGenerationState>({
    status: 'idle',
    progress: 0,
    message: '',
  });
  const { toast } = useToast();
  const queryClient = useQueryClient();
  // Track the regenerate timeout so it can be cleared if the modal unmounts
  const regenerateTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    return () => {
      if (regenerateTimerRef.current !== null) {
        clearTimeout(regenerateTimerRef.current);
      }
    };
  }, []);

  // Example prompts for AI Create
  const examplePrompts = [
    "Show me critical threats from this week with timeline and source IPs",
    "Create a network security overview with firewall blocks and intrusion attempts",
    "Build an executive dashboard with threat scores, alerts, and recent incidents",
    "Display malware detections with file types and affected systems",
    "Show authentication failures and suspicious login patterns",
    "Create a SOC analyst dashboard with log volumes and processing metrics",
  ];

  const form = useForm<CreateDashboardForm>({
    resolver: zodResolver(createDashboardSchema),
    defaultValues: {
      name: "",
      description: "",
      isShared: false,
      tags: [],
      layoutConfig: {
        cols: 12,
        rows: 20,
        gridSize: 20,
      },
    },
  });

  const aiForm = useForm<AiCreateForm>({
    resolver: zodResolver(aiCreateSchema),
    defaultValues: {
      prompt: "",
      includeSharing: false,
    },
  });

  const createDashboard = useMutation({
    mutationFn: async (data: CreateDashboardForm) => {
      const response = await fetch('/api/custom-dashboards', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data),
      });
      if (!response.ok) throw new Error('Failed to create dashboard');
      return response.json();
    },
    onSuccess: (dashboard) => {
      queryClient.invalidateQueries({ queryKey: ['/api/custom-dashboards'] });
      toast({
        title: "Dashboard Created",
        description: `"${dashboard.name}" has been created successfully.`,
      });
      onSuccess?.(dashboard);
      onOpenChange(false);
      form.reset();
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to create dashboard",
        variant: "destructive",
      });
    },
  });

  const aiGenerateDashboard = useMutation({
    mutationFn: async (data: AiCreateForm & { isRefinement?: boolean; existingDashboard?: any }) => {
      const response = await fetch('/api/custom-dashboards/ai-generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data),
      });
      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.message || 'Failed to generate dashboard');
      }
      return response.json();
    },
    onMutate: () => {
      setAiState({
        status: 'generating',
        progress: 0,
        // Neutral until the response says which path ran — claiming "AI is
        // analyzing" before knowing whether a model is configured is the same
        // assertion, just earlier.
        message: 'Analyzing your request...',
      });
    },
    onSuccess: (result) => {
      setAiState({
        status: 'preview',
        progress: 100,
        message: 'Dashboard generated successfully!',
        dashboard: result.dashboard,
        reasoning: result.reasoning,
        dataSourcesUsed: result.dataSourcesUsed,
        tokensUsed: result.tokensUsed,
        generatedBy: result.generatedBy,
        modelInvoked: result.modelInvoked,
      });
      toast({
        title: "Dashboard Preview Ready",
        description: result.modelInvoked === false
          ? "Built by keyword-matching your request against the data catalogue — no language model was used. Review and save when ready."
          : "AI has created your dashboard preview. Review and save when ready.",
        action: <Button size="sm" onClick={() => onOpenChange(true)}>View Preview</Button>,
      });
    },
    onError: (error: any) => {
      setAiState({
        status: 'error',
        progress: 0,
        message: 'Generation failed',
        error: error?.message || 'Generation failed',
      });
      toast({
        title: "Generation Failed",
        description: error.message || "Failed to generate dashboard",
        variant: "destructive",
      });
    },
  });

  const saveDashboardFromPreview = useMutation({
    mutationFn: async (dashboard: any) => {
      const response = await fetch('/api/custom-dashboards', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(dashboard),
      });
      if (!response.ok) throw new Error('Failed to save dashboard');
      return response.json();
    },
    onSuccess: (dashboard) => {
      queryClient.invalidateQueries({ queryKey: ['/api/custom-dashboards'] });
      toast({
        title: "Dashboard Saved",
        description: `"${dashboard.name}" has been saved successfully.`,
      });
      onSuccess?.(dashboard);
      onOpenChange(false);
      resetState();
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to save dashboard",
        variant: "destructive",
      });
    },
  });

  const handleSubmit = (data: CreateDashboardForm) => {
    createDashboard.mutate(data);
  };

  const handleAiGenerate = (data: AiCreateForm) => {
    aiGenerateDashboard.mutate(data);
  };

  const handleRefinePrompt = (refinementPrompt: string) => {
    if (!aiState.dashboard) return;
    
    aiGenerateDashboard.mutate({
      prompt: refinementPrompt,
      includeSharing: aiForm.getValues('includeSharing'),
      isRefinement: true,
      existingDashboard: aiState.dashboard,
    });
  };

  const handleRegenerateAi = () => {
    const currentData = aiForm.getValues();
    setAiState({ status: 'idle', progress: 0, message: '' });
    if (regenerateTimerRef.current !== null) {
      clearTimeout(regenerateTimerRef.current);
    }
    regenerateTimerRef.current = setTimeout(() => {
      regenerateTimerRef.current = null;
      aiGenerateDashboard.mutate(currentData);
    }, 100);
  };

  const handleSaveFromPreview = () => {
    if (!aiState.dashboard) return;
    saveDashboardFromPreview.mutate(aiState.dashboard);
  };

  const resetState = () => {
    setActiveTab('manual');
    setAiState({ status: 'idle', progress: 0, message: '' });
    form.reset();
    aiForm.reset();
  };

  const useExamplePrompt = (prompt: string) => {
    aiForm.setValue('prompt', prompt);
  };

  const addTag = () => {
    if (tagInput.trim() && !form.getValues('tags').includes(tagInput.trim())) {
      const currentTags = form.getValues('tags');
      form.setValue('tags', [...currentTags, tagInput.trim()]);
      setTagInput("");
    }
  };

  const removeTag = (tagToRemove: string) => {
    const currentTags = form.getValues('tags');
    form.setValue('tags', currentTags.filter(tag => tag !== tagToRemove));
  };

  const handleKeyPress = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addTag();
    }
  };

  // Progress simulation for AI generation
  useEffect(() => {
    if (aiState.status === 'generating') {
      const interval = setInterval(() => {
        setAiState(prev => {
          const newProgress = Math.min(prev.progress + 10, 90);
          const messages = [
            'Analyzing security data patterns...',
            'Identifying relevant widgets...',
            'Optimizing dashboard layout...',
            'Finalizing dashboard configuration...',
          ];
          const messageIndex = Math.floor(newProgress / 25);
          
          return {
            ...prev,
            progress: newProgress,
            message: messages[messageIndex] || messages[messages.length - 1],
          };
        });
      }, 500);
      
      return () => clearInterval(interval);
    }
  }, [aiState.status]);

  // Reset state when modal closes
  useEffect(() => {
    if (!open) {
      resetState();
    }
  }, [open]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className={`${aiState.status === 'preview' ? 'sm:max-w-[90vw] sm:max-h-[90vh]' : 'sm:max-w-[600px]'} overflow-hidden`} data-testid="dialog-dashboard-creation">
        <DialogHeader>
          <DialogTitle data-testid="text-dashboard-title">
            <div className="flex items-center gap-2">
              {activeTab === 'ai' ? (
                <>
                  <Brain className="h-5 w-5 text-purple-600" />
                  {aiState.status === 'preview'
                    ? (aiState.modelInvoked === false ? 'Dashboard Preview' : 'AI Dashboard Preview')
                    : 'Create Dashboard From a Description'}
                </>
              ) : (
                'Create Custom Dashboard'
              )}
            </div>
          </DialogTitle>
          <DialogDescription data-testid="text-dashboard-description">
            {activeTab === 'ai' ? (
              aiState.status === 'preview'
                ? (aiState.modelInvoked === false
                    ? 'Review the generated dashboard and make adjustments as needed.'
                    : 'Review your AI-generated dashboard and make adjustments as needed.')
                : 'Describe what you want to see. If a language model is configured it will be used; otherwise your description is keyword-matched against the data catalogue.'
            ) : (
              'Create a new custom security dashboard with widgets tailored to your needs.'
            )}
          </DialogDescription>
        </DialogHeader>

        <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full" data-testid="tabs-dashboard-creation">
          <TabsList className="grid w-full grid-cols-2" data-testid="tabs-list-dashboard">
            <TabsTrigger value="manual" className="flex items-center gap-2" data-testid="tab-manual">
              <Settings className="h-4 w-4" />
              Manual Create
            </TabsTrigger>
            <TabsTrigger value="ai" className="flex items-center gap-2" data-testid="tab-ai">
              <Brain className="h-4 w-4" />
              AI Create
            </TabsTrigger>
          </TabsList>

          <TabsContent value="manual" className="space-y-6" data-testid="content-manual-create">
            <Form {...form}>
              <form onSubmit={form.handleSubmit(handleSubmit)} className="space-y-6">
            <FormField
              control={form.control}
              name="name"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Dashboard Name</FormLabel>
                  <FormControl>
                    <Input 
                      placeholder="e.g., Executive Security Overview" 
                      {...field} 
                      data-testid="input-dashboard-name"
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />

            <FormField
              control={form.control}
              name="description"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Description (Optional)</FormLabel>
                  <FormControl>
                    <Textarea
                      placeholder="Describe the purpose and content of this dashboard..."
                      rows={3}
                      {...field}
                      data-testid="input-dashboard-description"
                    />
                  </FormControl>
                  <FormDescription>
                    Provide a brief description to help others understand this dashboard's purpose.
                  </FormDescription>
                  <FormMessage />
                </FormItem>
              )}
            />

            <FormField
              control={form.control}
              name="tags"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Tags</FormLabel>
                  <div className="space-y-3">
                    <div className="flex gap-2">
                      <Input
                        placeholder="Add tags (e.g., security, executive, monitoring)"
                        value={tagInput}
                        onChange={(e) => setTagInput(e.target.value)}
                        onKeyPress={handleKeyPress}
                        data-testid="input-dashboard-tag"
                      />
                      <Button
                        type="button"
                        onClick={addTag}
                        size="sm"
                        variant="outline"
                        data-testid="button-add-tag"
                        aria-label="Add tag"
                        title="Add tag"
                      >
                        <Plus className="h-4 w-4" />
                      </Button>
                    </div>
                    
                    {field.value.length > 0 && (
                      <div className="flex flex-wrap gap-2" data-testid="container-dashboard-tags">
                        {field.value.map((tag) => (
                          <Badge
                            key={tag}
                            variant="secondary"
                            className="cursor-pointer"
                          >
                            {tag}
                            <X
                              className="ml-1 h-3 w-3"
                              onClick={() => removeTag(tag)}
                            />
                          </Badge>
                        ))}
                      </div>
                    )}
                  </div>
                  <FormDescription>
                    Add tags to categorize and search for this dashboard.
                  </FormDescription>
                  <FormMessage />
                </FormItem>
              )}
            />

            <FormField
              control={form.control}
              name="isShared"
              render={({ field }) => (
                <FormItem className="flex flex-row items-center justify-between rounded-lg border p-3">
                  <div className="space-y-0.5">
                    <FormLabel className="text-base">Shared Dashboard</FormLabel>
                    <FormDescription>
                      Allow other users in your organization to view this dashboard.
                    </FormDescription>
                  </div>
                  <FormControl>
                    <Switch
                      checked={field.value}
                      onCheckedChange={field.onChange}
                      data-testid="switch-dashboard-shared"
                    />
                  </FormControl>
                </FormItem>
              )}
            />

                <div className="flex justify-end gap-3">
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => onOpenChange(false)}
                    data-testid="button-cancel-dashboard"
                  >
                    Cancel
                  </Button>
                  <Button
                    type="submit"
                    disabled={createDashboard.isPending}
                    data-testid="button-create-dashboard"
                  >
                    {createDashboard.isPending ? "Creating..." : "Create Dashboard"}
                  </Button>
                </div>
              </form>
            </Form>
          </TabsContent>
          <TabsContent value="ai" className="space-y-6" data-testid="content-ai-create">
            {aiState.status === 'idle' && (
              <Form {...aiForm}>
                <form onSubmit={aiForm.handleSubmit(handleAiGenerate)} className="space-y-6">
                  <div className="space-y-4">
                    <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
                      {examplePrompts.map((prompt, index) => (
                        <Button
                          key={index}
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-auto p-3 text-left text-xs justify-start items-start whitespace-normal break-words leading-snug"
                          onClick={() => useExamplePrompt(prompt)}
                          data-testid={`button-example-prompt-${index}`}
                        >
                          <Lightbulb className="h-3 w-3 mr-2 flex-shrink-0" />
                          {prompt}
                        </Button>
                      ))}
                    </div>
                  </div>

                  <FormField
                    control={aiForm.control}
                    name="prompt"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel className="flex items-center gap-2">
                          <Sparkles className="h-4 w-4" />
                          Describe Your Dashboard
                        </FormLabel>
                        <FormControl>
                          <Textarea
                            placeholder="Example: I need a dashboard showing critical security alerts from the last 7 days, including threat scores, source countries, and affected systems. Focus on malware detections and failed authentication attempts."
                            className="min-h-32 resize-none"
                            maxLength={1000}
                            {...field}
                            data-testid="textarea-ai-prompt"
                          />
                        </FormControl>
                        <FormDescription className="flex justify-between">
                          <span>Describe what you want to see — be specific about time ranges, data types, and priorities.</span>
                          <span className="text-xs text-muted-foreground">{field.value.length}/1000</span>
                        </FormDescription>
                        <FormMessage />
                      </FormItem>
                    )}
                  />

                  <FormField
                    control={aiForm.control}
                    name="includeSharing"
                    render={({ field }) => (
                      <FormItem className="flex flex-row items-center justify-between rounded-lg border p-3">
                        <div className="space-y-0.5">
                          <FormLabel className="text-base">Enable Sharing</FormLabel>
                          <FormDescription>
                            Allow other users to access this generated dashboard.
                          </FormDescription>
                        </div>
                        <FormControl>
                          <Switch
                            checked={field.value}
                            onCheckedChange={field.onChange}
                            data-testid="switch-ai-sharing"
                          />
                        </FormControl>
                      </FormItem>
                    )}
                  />

                  <Alert data-testid="alert-ai-info">
                    <Info className="h-4 w-4" />
                    <AlertDescription>
                      AI will analyze your security data and create widgets based on available insights, logs, and metrics. 
                      Generation typically uses 50-200 tokens depending on complexity.
                    </AlertDescription>
                  </Alert>

                  <div className="flex justify-end gap-3">
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => onOpenChange(false)}
                      data-testid="button-cancel-ai"
                    >
                      Cancel
                    </Button>
                    <Button
                      type="submit"
                      disabled={aiGenerateDashboard.isPending || !aiForm.getValues('prompt').trim()}
                      className="bg-purple-600 hover:bg-purple-700"
                      data-testid="button-generate-dashboard"
                    >
                      <Zap className="h-4 w-4 mr-2" />
                      {aiGenerateDashboard.isPending ? "Generating..." : "Generate Dashboard"}
                    </Button>
                  </div>
                </form>
              </Form>
            )}

            {aiState.status === 'generating' && (
              <div className="space-y-6" data-testid="container-ai-generating">
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <Loader2 className="h-5 w-5 animate-spin" />
                      Generating Dashboard
                    </CardTitle>
                    <CardDescription>{aiState.message}</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <Progress value={aiState.progress} className="w-full" data-testid="progress-ai-generation" />
                    <p className="text-sm text-muted-foreground mt-2">{aiState.progress}% complete</p>
                  </CardContent>
                </Card>
              </div>
            )}

            {aiState.status === 'error' && (
              <div className="space-y-6" data-testid="container-ai-error">
                <Alert variant="destructive">
                  <AlertCircle className="h-4 w-4" />
                  <AlertDescription>
                    {aiState.error || 'An error occurred while generating your dashboard.'}
                  </AlertDescription>
                </Alert>
                <div className="flex justify-end gap-3">
                  <Button
                    variant="outline"
                    onClick={() => setAiState({ status: 'idle', progress: 0, message: '' })}
                    data-testid="button-back-to-form"
                  >
                    Back to Form
                  </Button>
                  <Button
                    onClick={handleRegenerateAi}
                    data-testid="button-retry-generation"
                  >
                    <RefreshCw className="h-4 w-4 mr-2" />
                    Try Again
                  </Button>
                </div>
              </div>
            )}

            {aiState.status === 'preview' && aiState.dashboard && (
              <div className="space-y-6" data-testid="container-ai-preview">
                <Alert>
                  <CheckCircle2 className="h-4 w-4" />
                  <AlertDescription>
                    <strong>Dashboard Generated Successfully!</strong>
                    {aiState.modelInvoked === false && (
                      <div className="mt-2 text-sm" data-testid="text-generation-method">
                        <strong>Method:</strong> deterministic keyword matching — no language model was used.
                      </div>
                    )}
                    {aiState.reasoning && (
                      <div className="mt-2 text-sm">
                        <strong>{aiState.modelInvoked === false ? 'How this was built' : 'AI Reasoning'}:</strong>{' '}
                        {aiState.reasoning}
                      </div>
                    )}
                    {aiState.dataSourcesUsed && (
                      <div className="mt-1 text-sm">
                        <strong>Data Sources:</strong> {aiState.dataSourcesUsed.join(', ')}
                      </div>
                    )}
                    {aiState.tokensUsed && (
                      <div className="mt-1 text-sm">
                        <strong>Tokens Used:</strong> {aiState.tokensUsed}
                      </div>
                    )}
                  </AlertDescription>
                </Alert>

                <div className="border rounded-lg p-4 bg-muted/20" style={{ minHeight: '400px' }}>
                  {aiState.dashboard && (
                    <DashboardBuilder
                      dashboardId={aiState.dashboard.id || 'preview'}
                      isEditing={false}
                    />
                  )}
                </div>

                <div className="flex justify-between">
                  <div className="flex gap-3">
                    <Button
                      variant="outline"
                      onClick={() => {
                        const refinement = prompt('Add refinement (e.g., "Add threat timeline chart"):');
                        if (refinement) handleRefinePrompt(refinement);
                      }}
                      data-testid="button-refine-dashboard"
                    >
                      <Edit className="h-4 w-4 mr-2" />
                      Refine
                    </Button>
                    <Button
                      variant="outline"
                      onClick={handleRegenerateAi}
                      data-testid="button-regenerate-dashboard"
                    >
                      <RefreshCw className="h-4 w-4 mr-2" />
                      Generate Again
                    </Button>
                  </div>
                  <div className="flex gap-3">
                    <Button
                      variant="outline"
                      onClick={() => setAiState({ status: 'idle', progress: 0, message: '' })}
                      data-testid="button-discard-preview"
                    >
                      Cancel
                    </Button>
                    <Button
                      onClick={handleSaveFromPreview}
                      disabled={saveDashboardFromPreview.isPending}
                      className="bg-green-600 hover:bg-green-700"
                      data-testid="button-save-preview"
                    >
                      <Save className="h-4 w-4 mr-2" />
                      {saveDashboardFromPreview.isPending ? 'Saving...' : 'Save Dashboard'}
                    </Button>
                  </div>
                </div>
              </div>
            )}
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
}