import { useEffect, useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { useToast } from "@/hooks/use-toast";
import { apiRequest } from "@/lib/queryClient";
import { cn } from "@/lib/utils";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Brain,
  Search,
  AlertTriangle,
  FileText,
  Loader2,
  Sparkles,
  TrendingUp,
  Shield,
  MessageSquare,
  BarChart,
  Zap,
  Clock,
  Check,
  ChevronsUpDown
} from "lucide-react";
import { formatDateTime } from "@/lib/clock";

interface AnalysisRequest {
  id: string;
  type: 'offense' | 'log' | 'general';
  query: string;
  context?: any;
  timestamp: string;
  status: 'processing' | 'completed' | 'failed';
}

interface AnalysisResult {
  id: string;
  summary: string;
  findings: string[];
  recommendations: string[];
  confidence: number;
  severity: 'low' | 'medium' | 'high' | 'critical';
  iocs: string[];
  nextSteps: string[];
  /**
   * Who wrote the narrative. `modelUsed` names the model that PLANNED the
   * investigation and is set even when the model's write-up was refused, so
   * without this a deterministic report was labelled with the model's name.
   */
  reportSource?: 'model' | 'deterministic';
  /** Why the model's narrative was refused, when it was. */
  synthesisRejected?: string | null;
  /**
   * Who chose the actions. When the model did not plan (none assigned, over
   * budget, denied for this user, or an unusable plan), the built-in keyword
   * planner did — and the page used to show nothing, while the response and
   * the history record still named the model (2026-10-09).
   */
  plannerSource?: 'model' | 'fallback';
  plannerFallbackReason?: string | null;
  /**
   * Side-effecting actions the planner proposed that were NOT executed: this
   * page grants no response capabilities, so every block/isolate/ticket is
   * refused and returned as proposed. They used to be filtered out with the
   * failures, so the analyst never saw what was proposed.
   */
  proposedActions?: Array<{ action: string; params: Record<string, unknown>; reason: string }>;
}

/**
 * The page held its question, its settings and its last result in plain
 * useState — leaving via the sidebar or a linked offense (not clicking away
 * within the page) unmounts it, and all four reset to blank. An analyst who
 * had typed a question, or who had a completed investigation on screen, lost
 * it the moment something else caught their eye. Restored from sessionStorage
 * (a per-tab convenience, not a shareable link — the URL pattern the queue
 * pages use doesn't fit a full investigation report) so leaving and coming
 * back reads the page exactly as it was left.
 */
const AI_ANALYST_DRAFT_KEY = "exsiem:ai-analyst:draft";
interface AIAnalystDraft {
  query: string;
  type: 'offense' | 'log' | 'general';
  offenseId: string;
  result: AnalysisResult | null;
}
function loadAiAnalystDraft(): AIAnalystDraft | null {
  try {
    const raw = sessionStorage.getItem(AI_ANALYST_DRAFT_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export default function AIAnalystPage() {
  const [analysisQuery, setAnalysisQuery] = useState(() => loadAiAnalystDraft()?.query ?? "");
  const [analysisType, setAnalysisType] = useState<'offense' | 'log' | 'general'>(() => loadAiAnalystDraft()?.type ?? 'general');
  const [selectedOffense, setSelectedOffense] = useState<string>(() => loadAiAnalystDraft()?.offenseId ?? "");
  const [offensePickerOpen, setOffensePickerOpen] = useState(false);
  const [currentResult, setCurrentResult] = useState<AnalysisResult | null>(() => loadAiAnalystDraft()?.result ?? null);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  useEffect(() => {
    try {
      sessionStorage.setItem(AI_ANALYST_DRAFT_KEY, JSON.stringify({
        query: analysisQuery, type: analysisType, offenseId: selectedOffense, result: currentResult,
      }));
    } catch { /* storage unavailable or full — draft persistence is a convenience, not a requirement */ }
  }, [analysisQuery, analysisType, selectedOffense, currentResult]);

  // Fetch available offenses for analysis
  const { data: offenses = [], isError: offensesError } = useQuery<any[]>({
    queryKey: ["/api/offenses"],
  });

  // Load AI-accessible data for enhanced analysis context
  const { data: aiNotes = [], isError: aiNotesError } = useQuery<any[]>({
    queryKey: ["/api/ai/offense-notes"],
  });

  const { data: networkHierarchy, isError: networkHierarchyError } = useQuery<{ assets?: any[]; segments?: any[] }>({
    queryKey: ["/api/ai/network-hierarchy"],
  });

  // Fetch recent AI insights from database as analysis history
  const { data: fileInsights = [], isError: fileInsightsError } = useQuery<any[]>({
    queryKey: ["/api/insights"],
  });

  // Fetch available AI analyst actions
  const { data: aiActions = [], isError: aiActionsError } = useQuery<any[]>({
    queryKey: ["/api/ai-analyst/actions"],
  });

  // Transform file insights to analysis format (real data from database)
  const recentAnalyses = Array.isArray(fileInsights) ? fileInsights.slice(0, 5).map((insight: any) => ({
    id: insight.id?.toString() || '0',
    type: insight.category === 'threat_detection' ? 'offense' as const : 'log' as const,
    // An investigation is recorded under its own question (server/routes/investigationInsight.ts).
    query: insight.category === 'investigation' ? String(insight.title || 'Investigation') : `Analysis of ${insight.category || 'security data'}`,
    timestamp: insight.createdAt || new Date().toISOString(),
    status: 'completed' as const,
    result: {
      summary: insight.description || 'AI analysis completed',
      findings: Array.isArray(insight.mispTags) ? insight.mispTags : [insight.description || 'Analysis performed'],
      recommendations: insight.severity === 'critical' ? 
        ['Immediate investigation required', 'Escalate to security team'] : 
        ['Continue monitoring', 'Review related events'],
      confidence: parseFloat(insight.confidence || '0.75'),
      severity: (insight.severity || 'medium') as 'low' | 'medium' | 'high' | 'critical',
      iocs: Array.isArray(insight.mispTags) ? insight.mispTags.slice(0, 3) : [],
      nextSteps: ['Review findings', 'Take appropriate action']
    }
  })) : [];

  const runAnalysisMutation = useMutation({
    mutationFn: async (data: { query: string; type: string; offenseId?: string }) => {
      // Call the LLM-powered agentic investigation system
      // Tenant-aware: without X-Selected-Tenant the investigation collected
      // evidence from the DEFAULT tenant while the shell named the selected
      // workspace — an analyst reads the result as being about the tenant on
      // screen, so the wrong-tenant answer is worse than no answer.
      // The offense scope rides along ONLY for an Offense analysis. The selected
      // offense is restored from sessionStorage, so a "General" question used to
      // be silently scoped to whatever offense was last picked, and its actions
      // wrote "AI: …" entries to that offense's timeline (2026-10-12).
      const response = await apiRequest('/api/ai-analyst/investigate', 'POST', {
        query: data.query, offenseId: data.type === 'offense' ? data.offenseId : undefined,
      });
      
      if (!response.ok) {
        const err = await response.json().catch(() => ({}));
        throw new Error(err.error || 'Investigation failed');
      }
      
      const result = await response.json();
      const actionResults: any[] = result.actions || [];
      const successful = actionResults.filter((a: any) => a.success);
      
      // Extract key findings from action results
      const findings: string[] = [];
      const iocs: string[] = [];
      
      for (const action of successful) {
        findings.push(`[${action.actionName}] ${action.summary}`);
        // Collect IOCs from enrichment results
        if (Array.isArray(action.data?.recentLogs)) {
          const ips = action.data.recentLogs.map((l: any) => l.sourceIp).filter(Boolean);
          iocs.push(...ips);
        }
        if (action.data?.anomalies?.length > 0) {
          for (const a of action.data.anomalies.slice(0, 3)) {
            findings.push(`  BLADE: ${(a.severity || 'unknown').toUpperCase()} ${a.tactic || ''} — ${a.description || ''}`);
          }
        }
        if (action.data?.iocMatches > 0) findings.push(`  🚨 ${action.data.iocMatches} threat indicator matches`);
      }

      // Determine severity from action results
      const maxRisk = Math.max(0, ...actionResults.filter(a => typeof a.data?.riskScore === 'number').map(a => a.data.riskScore));
      const totalAnomalies = actionResults.filter(a => a.data?.anomalies).reduce((s: number, a: any) => s + a.data.anomalies.length, 0);
      const severity = maxRisk >= 80 || totalAnomalies >= 10 ? 'critical'
        : maxRisk >= 60 || totalAnomalies >= 5 ? 'high'
        : maxRisk >= 30 || totalAnomalies >= 2 ? 'medium' : 'low';

      return {
        id: Date.now().toString(),
        summary: result.synthesizedReport || result.summary || 'Investigation complete',
        findings: findings.length > 0 ? findings : ['No significant findings from investigation'],
        recommendations: [
          totalAnomalies > 0 ? 'Review BLADE behavioral anomalies in detail' : null,
          maxRisk > 30 ? 'Escalate high-risk entities to SOC lead' : null,
          'Continue monitoring affected entities',
          'Cross-reference with threat intelligence feeds',
        ].filter(Boolean) as string[],
        confidence: successful.length / Math.max(actionResults.length, 1),
        severity,
        iocs: [...new Set(iocs)].slice(0, 10),
        nextSteps: ['Review full investigation report', 'Check MITRE ATT&CK mappings', 'Update correlation rules if needed'],
        // Extra fields from the agentic system
        modelUsed: result.modelUsed,
        reportSource: result.reportSource,
        synthesisRejected: result.synthesisRejected,
        plannerSource: result.plannerSource,
        plannerFallbackReason: result.plannerFallbackReason,
        proposedActions: actionResults
          .filter((a: any) => a.success === false && a.data?.proposed === true)
          .map((a: any) => ({ action: String(a.data.action ?? a.actionName), params: a.data.params ?? {}, reason: String(a.data.reason ?? '') })),
        totalDuration: result.totalDuration,
        plan: result.plan,
        actionCount: actionResults.length,
        synthesizedReport: result.synthesizedReport,
      } as AnalysisResult;
    },
    onSuccess: (result) => {
      setCurrentResult(result);
      toast({
        title: "Analysis Complete",
        description: "AI analyst has finished processing your request.",
      });
      setAnalysisQuery("");
      // The route records each investigation as an insight, and the history list
      // below reads /api/insights — so this refresh now shows the analysis just run.
      void queryClient.invalidateQueries({ queryKey: ["/api/insights"] });
    },
    onError: (error: any) => {
      toast({
        title: "Analysis Failed",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const handleRunAnalysis = () => {
    if (!analysisQuery.trim()) {
      toast({
        title: "Query Required",
        description: "Please enter a question or analysis request.",
        variant: "destructive",
      });
      return;
    }

    runAnalysisMutation.mutate({
      query: analysisQuery,
      type: analysisType,
      offenseId: selectedOffense || undefined,
    });
  };

  // Short, human-readable reference for an offense UUID (e.g. "a1b2c3d4").
  const shortId = (id?: string) => (id ? `#${String(id).slice(0, 8)}` : "");
  const selectedOffenseObj = offenses.find((o: any) => o.id === selectedOffense);

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'critical': return 'bg-red-100 text-red-800 dark:bg-red-900/20 dark:text-red-300';
      case 'high': return 'bg-orange-100 text-orange-800 dark:bg-orange-900/20 dark:text-orange-300';
      case 'medium': return 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/20 dark:text-yellow-300';
      case 'low': return 'bg-green-100 text-green-800 dark:bg-green-900/20 dark:text-green-300';
      default: return 'bg-muted text-muted-foreground';
    }
  };

  if (offensesError || fileInsightsError || aiActionsError) return (
    <div className="p-6">
      <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
        Failed to load data. Please refresh the page.
      </div>
    </div>
  );

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="space-y-6">
        <SIEMNavigation
          title="AI Analyst"
          icon={Brain}
          backTo="/"
        />

        <div className="container mx-auto px-4 space-y-6">
          {/* Header with capabilities */}
          <div className="bg-gradient-to-r from-purple-50 to-blue-50 dark:from-purple-900/20 dark:to-blue-900/20 border border-purple-200 dark:border-purple-800 rounded-lg p-6">
            <div className="flex items-start space-x-3">
              <Sparkles className="h-6 w-6 text-purple-600 dark:text-purple-400 mt-0.5" />
              <div>
                <h3 className="font-medium text-purple-900 dark:text-purple-100 mb-2">AI Security Analyst</h3>
                <p className="text-sm text-purple-700 dark:text-purple-300 mb-3">
                  Let AI dig deeper into your security data. Ask questions about offenses, analyze log patterns, 
                  investigate threats, and get expert-level security insights.
                </p>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
                  <div className="flex items-center space-x-1">
                    <AlertTriangle className="h-3 w-3" />
                    <span>Offense Analysis</span>
                  </div>
                  <div className="flex items-center space-x-1">
                    <Search className="h-3 w-3" />
                    <span>Log Investigation</span>
                  </div>
                  <div className="flex items-center space-x-1">
                    <TrendingUp className="h-3 w-3" />
                    <span>Pattern Detection</span>
                  </div>
                  <div className="flex items-center space-x-1">
                    <Shield className="h-3 w-3" />
                    <span>Threat Hunting</span>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <Tabs defaultValue="query" className="space-y-4">
            <TabsList>
              <TabsTrigger value="query">New Analysis</TabsTrigger>
              <TabsTrigger value="history">Analysis History</TabsTrigger>
              <TabsTrigger value="insights">AI Insights</TabsTrigger>
              <TabsTrigger value="actions">Actions ({aiActions.length})</TabsTrigger>
            </TabsList>

            <TabsContent value="query" className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <MessageSquare className="h-5 w-5" />
                    <span>Ask the AI Analyst</span>
                  </CardTitle>
                  <CardDescription>
                    Describe what you want to investigate or ask a security question
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <label className="text-sm font-medium">Analysis Type</label>
                      <Select value={analysisType} onValueChange={(value: any) => setAnalysisType(value)}>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="general">General Investigation</SelectItem>
                          <SelectItem value="offense">Specific Offense</SelectItem>
                          <SelectItem value="log">Log Analysis</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>

                    {analysisType === 'offense' && (
                      <div className="space-y-2">
                        <label className="text-sm font-medium">Offense</label>
                        <Popover open={offensePickerOpen} onOpenChange={setOffensePickerOpen}>
                          <PopoverTrigger asChild>
                            <Button
                              variant="outline"
                              role="combobox"
                              aria-expanded={offensePickerOpen}
                              className="w-full justify-between font-normal"
                            >
                              {selectedOffenseObj ? (
                                <span className="truncate">
                                  <span className="font-mono text-xs text-muted-foreground mr-2">{shortId(selectedOffenseObj.id)}</span>
                                  {selectedOffenseObj.title}
                                </span>
                              ) : (
                                <span className="text-muted-foreground">Type an ID or title to find an offense…</span>
                              )}
                              <ChevronsUpDown className="ml-2 h-4 w-4 shrink-0 opacity-50" />
                            </Button>
                          </PopoverTrigger>
                          <PopoverContent className="w-[--radix-popover-trigger-width] p-0" align="start">
                            <Command
                              filter={(value, search) =>
                                value.toLowerCase().includes(search.toLowerCase()) ? 1 : 0
                              }
                            >
                              <CommandInput placeholder="Search by ID or title…" />
                              <CommandList>
                                <CommandEmpty>No matching offense.</CommandEmpty>
                                <CommandGroup>
                                  {offenses.map((offense: any) => (
                                    <CommandItem
                                      key={offense.id}
                                      // value is what CommandInput filters against — include id + title + severity
                                      value={`${offense.id} ${shortId(offense.id)} ${offense.title} ${offense.severity}`}
                                      onSelect={() => {
                                        setSelectedOffense(offense.id);
                                        setOffensePickerOpen(false);
                                      }}
                                    >
                                      <Check
                                        className={cn(
                                          "mr-2 h-4 w-4",
                                          selectedOffense === offense.id ? "opacity-100" : "opacity-0"
                                        )}
                                      />
                                      <div className="flex flex-col min-w-0">
                                        <span className="truncate">{offense.title}</span>
                                        <span className="text-xs text-muted-foreground font-mono">
                                          {shortId(offense.id)} · {offense.severity}
                                        </span>
                                      </div>
                                    </CommandItem>
                                  ))}
                                </CommandGroup>
                              </CommandList>
                            </Command>
                          </PopoverContent>
                        </Popover>
                        {selectedOffenseObj && (
                          <p className="text-xs text-muted-foreground">
                            Selected: <span className="font-mono">{shortId(selectedOffenseObj.id)}</span> — full ID{" "}
                            <span className="font-mono break-all">{selectedOffenseObj.id}</span>
                          </p>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="space-y-2">
                    <label className="text-sm font-medium">Your Question</label>
                    <Textarea
                      placeholder="e.g., 'What attack techniques were used in this offense?' or 'Show me unusual patterns in the authentication logs' or 'Help me understand the lateral movement in this incident'"
                      value={analysisQuery}
                      onChange={(e) => setAnalysisQuery(e.target.value)}
                      className="min-h-[100px]"
                    />
                  </div>

                  <Button 
                    onClick={handleRunAnalysis}
                    disabled={runAnalysisMutation.isPending}
                    className="w-full"
                  >
                    {runAnalysisMutation.isPending ? (
                      <>
                        <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                        AI is analyzing...
                      </>
                    ) : (
                      <>
                        <Brain className="h-4 w-4 mr-2" />
                        Run AI Analysis
                      </>
                    )}
                  </Button>

                  {/* Analysis Result */}
                  {currentResult && (
                    <div className="border rounded-lg p-4 space-y-4 bg-muted/40">
                      <div className="flex items-center justify-between">
                        <h4 className="font-semibold flex items-center gap-2">
                          <Brain className="h-4 w-4 text-purple-500" />
                          Analysis Result
                        </h4>
                        <div className="flex items-center gap-2">
                          <Badge className={getSeverityColor(currentResult.severity)}>{currentResult.severity}</Badge>
                          <span className="text-xs text-muted-foreground">Confidence: {Math.round(currentResult.confidence * 100)}%</span>
                        </div>
                      </div>
                      {/* Say who wrote this. The model that PLANNED the run is
                          named either way, so a deterministic write-up used to
                          carry the model's name with nothing to distinguish it. */}
                      {currentResult.plannerSource === 'fallback' && (
                        <div
                          className="text-xs rounded border border-amber-300 bg-amber-50 px-3 py-2 text-amber-900 dark:border-amber-700/60 dark:bg-amber-950/40 dark:text-amber-200"
                          data-testid="fallback-planner-notice"
                        >
                          <span className="font-medium">The model did not plan this investigation.</span>{' '}
                          The built-in keyword planner chose the actions from the words in your question
                          {currentResult.plannerFallbackReason ? ` (${currentResult.plannerFallbackReason})` : ''}.
                        </div>
                      )}
                      {(currentResult.proposedActions?.length ?? 0) > 0 && (
                        <div
                          className="text-xs rounded border border-blue-300 bg-blue-50 px-3 py-2 text-blue-900 dark:border-blue-700/60 dark:bg-blue-950/40 dark:text-blue-200"
                          data-testid="proposed-actions-notice"
                        >
                          <span className="font-medium">Proposed, not executed:</span>{' '}
                          {currentResult.proposedActions!.map((p) => `${p.action}${p.params && Object.keys(p.params).length ? ` ${JSON.stringify(p.params)}` : ''}`).join('; ')}.
                          {' '}Response actions need an explicit grant per run; this page does not grant any.
                        </div>
                      )}
                      {currentResult.reportSource === 'deterministic' && (
                        <div
                          className="text-xs rounded border border-amber-300 bg-amber-50 px-3 py-2 text-amber-900 dark:border-amber-700/60 dark:bg-amber-950/40 dark:text-amber-200"
                          data-testid="deterministic-report-notice"
                        >
                          <span className="font-medium">Written from the collected results, not by the model.</span>{' '}
                          The model did not return a usable write-up
                          {currentResult.synthesisRejected ? ` (${currentResult.synthesisRejected})` : ''}
                          , so this summary is built directly from what the investigation actually gathered.
                        </div>
                      )}
                      <p className="text-sm text-gray-700 dark:text-gray-300">{currentResult.summary}</p>
                      <div className="grid md:grid-cols-2 gap-4">
                        <div>
                          <h5 className="text-sm font-medium mb-2">Key Findings</h5>
                          <ul className="text-sm space-y-1">
                            {currentResult.findings.map((f, i) => (
                              <li key={`finding-${i}`} className="flex items-start gap-2">
                                <span className="text-blue-500 mt-0.5">•</span>
                                <span className="break-all">{f}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                        <div>
                          <h5 className="text-sm font-medium mb-2">Recommendations</h5>
                          <ul className="text-sm space-y-1">
                            {currentResult.recommendations.map((r, i) => (
                              <li key={`rec-${i}`} className="flex items-start gap-2">
                                <span className="text-green-500 mt-0.5">✓</span>
                                <span>{r}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                      {currentResult.iocs.length > 0 && (
                        <div>
                          <h5 className="text-sm font-medium mb-2">Source IPs / Indicators</h5>
                          <div className="flex flex-wrap gap-2">
                            {currentResult.iocs.map((ioc, i) => (
                              <Badge key={`ioc-${i}-${ioc}`} variant="outline" className="font-mono text-xs">{ioc}</Badge>
                            ))}
                          </div>
                        </div>
                      )}
                      <div>
                        <h5 className="text-sm font-medium mb-2">Next Steps</h5>
                        <ul className="text-sm space-y-1">
                          {currentResult.nextSteps.map((s, i) => (
                            <li key={`step-${i}`} className="flex items-start gap-2">
                              <span className="text-orange-500 mt-0.5">→</span>
                              <span>{s}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                      <Button variant="outline" size="sm" onClick={() => setCurrentResult(null)}>Clear Result</Button>
                    </div>
                  )}

                  {/* Context Information */}
                  <div className="bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 rounded-lg p-4 mb-4">
                    <div className="flex items-center gap-2 mb-2">
                      <Brain className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                      <span className="text-sm font-medium text-blue-800 dark:text-blue-200">AI Context Available</span>
                    </div>
                    <div className="text-xs text-blue-700 dark:text-blue-300 space-y-1">
                      <div>• {aiNotes.length} case management notes available for analysis</div>
                      <div>• Network hierarchy with {networkHierarchy?.assets?.length || 0} assets across {networkHierarchy?.segments?.length || 0} segments</div>
                      <div>• Historical offense patterns and investigation findings</div>
                    </div>
                  </div>

                  {/* Example queries */}
                  <div className="border-t pt-4">
                    <p className="text-sm font-medium mb-2">Example Questions:</p>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                      <button 
                        className="text-left p-2 rounded bg-muted/50 hover:bg-muted transition-colors"
                        onClick={() => setAnalysisQuery("What are the indicators of lateral movement in our network logs?")}
                      >
                        "What are the indicators of lateral movement in our network logs?"
                      </button>
                      <button 
                        className="text-left p-2 rounded bg-muted/50 hover:bg-muted transition-colors"
                        onClick={() => setAnalysisQuery("Analyze the attack chain and suggest containment strategies")}
                      >
                        "Analyze the attack chain and suggest containment strategies"
                      </button>
                      <button 
                        className="text-left p-2 rounded bg-muted/50 hover:bg-muted transition-colors"
                        onClick={() => setAnalysisQuery("Find patterns that indicate data exfiltration attempts")}
                      >
                        "Find patterns that indicate data exfiltration attempts"
                      </button>
                      <button 
                        className="text-left p-2 rounded bg-muted/50 hover:bg-muted transition-colors"
                        onClick={() => setAnalysisQuery("What threat actor TTPs match this attack pattern?")}
                      >
                        "What threat actor TTPs match this attack pattern?"
                      </button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="history" className="space-y-4">
              <div className="grid gap-4">
                {recentAnalyses.length === 0 ? (
                  <Card>
                    <CardContent className="py-12 text-center text-gray-500 dark:text-gray-400">
                      <Clock className="h-10 w-10 mx-auto mb-3 opacity-30" />
                      <p className="font-medium">No analysis history yet</p>
                      <p className="text-sm mt-1">Run an AI analysis from the New Analysis tab to see results here.</p>
                    </CardContent>
                  </Card>
                ) : (
                recentAnalyses.map((analysis) => (
                  <Card key={analysis.id}>
                    <CardHeader>
                      <div className="flex items-center justify-between">
                        <CardTitle className="text-base">{analysis.query}</CardTitle>
                        <div className="flex items-center space-x-2">
                          <Badge variant="outline">{analysis.type}</Badge>
                          <Badge className={getSeverityColor(analysis.result.severity)}>
                            {analysis.result.severity}
                          </Badge>
                        </div>
                      </div>
                      <CardDescription>
                        {formatDateTime(analysis.timestamp)} • Confidence: {Math.round((analysis.result.confidence ?? 0) * 100)}%
                      </CardDescription>
                    </CardHeader>
                    <CardContent className="space-y-4">
                      <div>
                        <h4 className="font-medium mb-2">Summary</h4>
                        <p className="text-sm text-gray-600 dark:text-gray-300">{analysis.result.summary}</p>
                      </div>

                      <div className="grid md:grid-cols-2 gap-4">
                        <div>
                          <h4 className="font-medium mb-2">Key Findings</h4>
                          <ul className="text-sm space-y-1">
                            {analysis.result.findings.map((finding: string, index: number) => (
                              <li key={index} className="flex items-start space-x-2">
                                <span className="text-blue-600 dark:text-blue-400">•</span>
                                <span>{finding}</span>
                              </li>
                            ))}
                          </ul>
                        </div>

                        <div>
                          <h4 className="font-medium mb-2">Recommendations</h4>
                          <ul className="text-sm space-y-1">
                            {analysis.result.recommendations.map((rec, index) => (
                              <li key={index} className="flex items-start space-x-2">
                                <span className="text-green-600 dark:text-green-400">✓</span>
                                <span>{rec}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>

                      {analysis.result.iocs.length > 0 && (
                        <div>
                          <h4 className="font-medium mb-2">Indicators of Compromise</h4>
                          <div className="flex flex-wrap gap-2">
                            {analysis.result.iocs.map((ioc: string, index: number) => (
                              <Badge key={index} variant="outline" className="font-mono text-xs">
                                {ioc}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      )}

                      <div>
                        <h4 className="font-medium mb-2">Next Steps</h4>
                        <ul className="text-sm space-y-1">
                          {analysis.result.nextSteps.map((step, index) => (
                            <li key={index} className="flex items-start space-x-2">
                              <span className="text-orange-600 dark:text-orange-400">→</span>
                              <span>{step}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    </CardContent>
                  </Card>
                ))
                )}
              </div>
            </TabsContent>

            <TabsContent value="insights" className="space-y-4">
              <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center space-x-2 text-base">
                      <BarChart className="h-4 w-4" />
                      <span>Analysis Summary</span>
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    {(() => {
                      const total = Array.isArray(fileInsights) ? fileInsights.length : 0;
                      const highConf = Array.isArray(fileInsights) ? fileInsights.filter((i: any) => parseFloat(i.confidence ?? 0) >= 0.8).length : 0;
                      const critical = Array.isArray(fileInsights) ? fileInsights.filter((i: any) => i.severity === "critical").length : 0;
                      return (
                        <div className="space-y-3">
                          <div className="flex justify-between">
                            <span className="text-sm">Total Analyses</span>
                            <span className="font-medium">{total}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-sm">High Confidence</span>
                            <span className="font-medium">{highConf}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-sm">Critical Findings</span>
                            <span className="font-medium text-red-600">{critical}</span>
                          </div>
                        </div>
                      );
                    })()}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center space-x-2 text-base">
                      <TrendingUp className="h-4 w-4" />
                      <span>Top Threats</span>
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    {(() => {
                      const catCounts: Record<string, number> = {};
                      if (Array.isArray(fileInsights)) {
                        for (const i of fileInsights as any[]) {
                          const c = i.category || "Unknown";
                          catCounts[c] = (catCounts[c] || 0) + 1;
                        }
                      }
                      const top = Object.entries(catCounts).sort((a, b) => b[1] - a[1]).slice(0, 3);
                      const max = top[0]?.[1] || 1;
                      const colors = ["bg-red-600", "bg-orange-600", "bg-yellow-600"];
                      if (top.length === 0) return <p className="text-sm text-gray-500 dark:text-gray-400">No analysis data yet.</p>;
                      return (
                        <div className="space-y-2">
                          {top.map(([cat, count], i) => (
                            <div key={cat} className="text-sm">
                              <div className="flex justify-between mb-1">
                                <span className="truncate max-w-[120px]">{cat}</span>
                                <span>{count}</span>
                              </div>
                              <div className="w-full bg-gray-200 dark:bg-gray-700 rounded-full h-1">
                                <div className={`${colors[i]} h-1 rounded-full`} style={{width: `${Math.round((count / max) * 100)}%`}}></div>
                              </div>
                            </div>
                          ))}
                        </div>
                      );
                    })()}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center space-x-2 text-base">
                      <Brain className="h-4 w-4" />
                      <span>AI Performance</span>
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    {(() => {
                      const all = Array.isArray(fileInsights) ? fileInsights as any[] : [];
                      const confs = all.map(i => parseFloat(i.confidence ?? 0)).filter(n => !isNaN(n));
                      const avgConf = confs.length ? confs.reduce((a, b) => a + b, 0) / confs.length : 0;
                      const completed = all.filter(i => i.status !== "failed").length;
                      const successRate = all.length ? (completed / all.length) * 100 : 0;
                      return (
                        <div className="space-y-3">
                          <div className="flex justify-between">
                            <span className="text-sm">Avg Confidence</span>
                            <span className="font-medium">{all.length ? `${(avgConf * 100).toFixed(1)}%` : "—"}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-sm">Analyses Stored</span>
                            <span className="font-medium">{all.length}</span>
                          </div>
                          <div className="flex justify-between">
                            <span className="text-sm">Success Rate</span>
                            <span className="font-medium text-green-600">{all.length ? `${successRate.toFixed(1)}%` : "—"}</span>
                          </div>
                        </div>
                      );
                    })()}
                  </CardContent>
                </Card>
              </div>
            </TabsContent>

            <TabsContent value="actions" className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Zap className="h-5 w-5" />
                    <span>Available AI Actions</span>
                  </CardTitle>
                  <CardDescription>
                    The AI analyst can execute these {aiActions.length} actions during investigations. 
                    When you ask a question, the LLM plans which actions to run, executes them against real data, 
                    then synthesizes a report.
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  {aiActions.length > 0 ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {aiActions.map((action: any) => (
                        <div key={action.name} className="border rounded-lg p-3 hover:bg-muted/50">
                          <div className="flex items-center gap-2 mb-1">
                            <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-mono font-medium bg-purple-100 text-purple-800 dark:bg-purple-900 dark:text-purple-200">
                              {action.name}
                            </span>
                          </div>
                          <p className="text-sm text-muted-foreground">{action.description}</p>
                          <p className="text-xs text-muted-foreground mt-1 font-mono">params: {action.parameters}</p>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-center py-4 text-muted-foreground">Loading actions...</p>
                  )}
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </div>
      </div>
    </RoleGuard>
  );
}