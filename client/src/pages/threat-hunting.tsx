import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Progress } from "@/components/ui/progress";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Separator } from "@/components/ui/separator";
import { ScrollArea } from "@/components/ui/scroll-area";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { Link } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Search,
  Plus,
  Shield,
  AlertTriangle,
  Clock,
  ChevronRight,
  Loader2,
  Play,
  Brain,
  Trash2,
  CheckCircle,
  XCircle,
  Target,
  FileText,
  Database,
  Filter,
  Tag,
  TrendingUp,
  Activity,
  Eye,
  Link2,
  ExternalLink,
  RefreshCw,
  Minus,
} from "lucide-react";

// ── Types ─────────────────────────────────────────────────────────────────────

interface ThreatHunt {
  id: string;
  tenantId: string;
  title: string;
  hypothesis: string;
  status: "draft" | "active" | "evidence_gathering" | "analyzing" | "concluded" | "false_positive";
  priority: "critical" | "high" | "medium" | "low";
  huntType: "hypothesis" | "ioc_sweep" | "ttp_hunt" | "anomaly_hunt" | "scheduled";
  assignedTo?: string;
  targetScope: {
    sources?: string[];
    timeRange?: { start: string; end: string };
    entities?: string[];
  };
  queries: HuntQuery[];
  evidenceItems: EvidenceItem[];
  aiAnalysis?: string;
  conclusion?: string;
  severity?: string;
  isTruePositive?: boolean;
  mitreMapping: string[];
  relatedOffenseId?: string;
  tags: string[];
  startedAt?: string;
  concludedAt?: string;
  createdAt: string;
  updatedAt: string;
}

interface HuntQuery {
  id: string;
  query: string;
  queryType: "exql" | "regex" | "ioc";
  description: string;
  results: any[];
  resultCount: number;
  /** True when resultCount is the server's row cap, not the population. */
  capped?: boolean;
  /** The engine's refusal: the query did NOT run, so resultCount 0 is not a no-match. */
  error?: string;
  executedAt: string;
}

interface EvidenceItem {
  id: string;
  logId?: string;
  summary: string;
  relevance: number;
  addedAt: string;
  addedBy: string;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const statusColors: Record<string, string> = {
  draft:              "bg-muted text-muted-foreground",
  active:             "bg-blue-100 text-blue-700 dark:bg-blue-900 dark:text-blue-300",
  evidence_gathering: "bg-yellow-100 text-yellow-700 dark:bg-yellow-900 dark:text-yellow-300",
  analyzing:          "bg-purple-100 text-purple-700 dark:bg-purple-900 dark:text-purple-300",
  concluded:          "bg-green-100 text-green-700 dark:bg-green-900 dark:text-green-300",
  false_positive:     "bg-muted text-muted-foreground",
};

const priorityDots: Record<string, string> = {
  critical: "bg-red-500",
  high:     "bg-orange-500",
  medium:   "bg-yellow-500",
  low:      "bg-blue-500",
};

const huntTypeLabels: Record<string, string> = {
  hypothesis:    "Hypothesis",
  ioc_sweep:     "IOC Sweep",
  ttp_hunt:      "TTP Hunt",
  anomaly_hunt:  "Anomaly",
  scheduled:     "Scheduled",
};

function timeAgo(dateStr: string | null | undefined): string {
  if (!dateStr) return "—";
  const d = new Date(dateStr);
  if (isNaN(d.getTime())) return "—";
  const diff = Date.now() - d.getTime();
  const hours = Math.floor(diff / 3600000);
  if (hours < 1) return "just now";
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function statusLabel(status: string): string {
  return {
    draft:              "Draft",
    active:             "Active",
    evidence_gathering: "Evidence",
    analyzing:          "Analyzing",
    concluded:          "Concluded",
    false_positive:     "False Positive",
  }[status] ?? status;
}

// ── Create Hunt Dialog ────────────────────────────────────────────────────────

interface CreateHuntDialogProps {
  open: boolean;
  onClose: () => void;
  onCreate: (hunt: ThreatHunt) => void;
}

function CreateHuntDialog({ open, onClose, onCreate }: CreateHuntDialogProps) {
  const [title, setTitle] = useState("");
  const [hypothesis, setHypothesis] = useState("");
  const [huntType, setHuntType] = useState("hypothesis");
  const [priority, setPriority] = useState("medium");
  const { toast } = useToast();

  const mutation = useMutation({
    mutationFn: (data: any) => apiJson<ThreatHunt>("/api/threat-hunts", "POST", data),
    onSuccess: (hunt) => {
      toast({ title: "Hunt created", description: `"${hunt.title}" is ready.` });
      onCreate(hunt);
      onClose();
      setTitle(""); setHypothesis("");
    },
    onError: (err: any) => {
      toast({ title: "Failed to create hunt", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  return (
    <Dialog open={open} onOpenChange={onClose}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Plus className="h-5 w-5 text-blue-500" />
            New Threat Hunt
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-4 py-2">
          <div className="space-y-1.5">
            <Label>Title</Label>
            <Input
              placeholder="e.g., Suspicious PowerShell execution investigation"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label>Hypothesis</Label>
            <Textarea
              placeholder="I believe an attacker has established persistence via scheduled tasks on workstations in the Finance segment..."
              rows={3}
              value={hypothesis}
              onChange={(e) => setHypothesis(e.target.value)}
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label>Hunt Type</Label>
              <Select value={huntType} onValueChange={setHuntType}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="hypothesis">Hypothesis-driven</SelectItem>
                  <SelectItem value="ioc_sweep">IOC Sweep</SelectItem>
                  <SelectItem value="ttp_hunt">TTP Hunt</SelectItem>
                  <SelectItem value="anomaly_hunt">Anomaly Hunt</SelectItem>
                  <SelectItem value="scheduled">Scheduled</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>Priority</Label>
              <Select value={priority} onValueChange={setPriority}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>Cancel</Button>
          <Button
            onClick={() => mutation.mutate({ title, hypothesis, huntType, priority })}
            disabled={!title || mutation.isPending}
          >
            {mutation.isPending ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : <Plus className="h-4 w-4 mr-1" />}
            Create Hunt
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ── Hypothesis Tab ────────────────────────────────────────────────────────────

function HypothesisTab({ hunt, onUpdate }: { hunt: ThreatHunt; onUpdate: () => void }) {
  const [hypothesis, setHypothesis] = useState(hunt.hypothesis);
  const [scopeSources, setScopeSources] = useState((hunt.targetScope?.sources ?? []).join(", "));
  const [scopeEntities, setScopeEntities] = useState((hunt.targetScope?.entities ?? []).join(", "));
  const [scopeStart, setScopeStart] = useState(hunt.targetScope?.timeRange?.start ?? "");
  const [scopeEnd, setScopeEnd] = useState(hunt.targetScope?.timeRange?.end ?? "");
  const { toast } = useToast();
  const queryClient = useQueryClient();

  useEffect(() => {
    setHypothesis(hunt.hypothesis);
    setScopeSources((hunt.targetScope?.sources ?? []).join(", "));
    setScopeEntities((hunt.targetScope?.entities ?? []).join(", "));
    setScopeStart(hunt.targetScope?.timeRange?.start ?? "");
    setScopeEnd(hunt.targetScope?.timeRange?.end ?? "");
  }, [hunt.id]);

  const saveMutation = useMutation({
    mutationFn: (data: any) => apiJson(`/api/threat-hunts/${hunt.id}`, "PATCH", data),
    onSuccess: () => {
      toast({ title: "Saved", description: "Hunt updated." });
      queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts", hunt.id] });
      queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts"] });
      onUpdate();
    },
    onError: (err: any) => {
      toast({ title: "Save failed", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const startHuntMutation = useMutation({
    mutationFn: () => apiJson(`/api/threat-hunts/${hunt.id}`, "PATCH", {
      status: "active",
      hypothesis,
      targetScope: {
        sources: scopeSources.split(",").map((s) => s.trim()).filter(Boolean),
        entities: scopeEntities.split(",").map((e) => e.trim()).filter(Boolean),
        timeRange: scopeStart && scopeEnd ? { start: scopeStart, end: scopeEnd } : undefined,
      },
    }),
    onSuccess: () => {
      toast({ title: "Hunt started!", description: "Status set to Active." });
      queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts"] });
      queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts", hunt.id] });
      onUpdate();
    },
    onError: (err: any) => {
      toast({ title: "Failed to start hunt", description: err?.message || "Operation failed", variant: "destructive" });
    },
  });

  return (
    <div className="space-y-5 py-2">
      <div className="space-y-2">
        <Label className="text-sm font-semibold">Hunt Hypothesis</Label>
        <Textarea
          className="text-sm min-h-[100px] font-medium"
          placeholder="Describe what you believe is happening and why. E.g., 'I believe APT group X has established persistence via scheduled tasks...'"
          value={hypothesis}
          onChange={(e) => setHypothesis(e.target.value)}
        />
        <p className="text-xs text-muted-foreground">
          A good hypothesis is specific, falsifiable, and based on threat intelligence or observed anomalies.
        </p>
      </div>

      <Separator />

      <div className="space-y-3">
        <Label className="text-sm font-semibold">Scope Configuration</Label>
        <div className="grid grid-cols-2 gap-3">
          <div className="space-y-1.5">
            <Label className="text-xs text-muted-foreground">Log Sources (comma-separated)</Label>
            <Input
              placeholder="firewall, windows, endpoint"
              value={scopeSources}
              onChange={(e) => setScopeSources(e.target.value)}
              className="text-sm"
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-xs text-muted-foreground">Target Entities</Label>
            <Input
              placeholder="192.168.1.0/24, WORKSTATION-01"
              value={scopeEntities}
              onChange={(e) => setScopeEntities(e.target.value)}
              className="text-sm"
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-xs text-muted-foreground">Start Time</Label>
            <Input
              type="datetime-local"
              value={scopeStart}
              onChange={(e) => setScopeStart(e.target.value)}
              className="text-sm"
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-xs text-muted-foreground">End Time</Label>
            <Input
              type="datetime-local"
              value={scopeEnd}
              onChange={(e) => setScopeEnd(e.target.value)}
              className="text-sm"
            />
          </div>
        </div>
      </div>

      <div className="flex gap-2">
        <Button
          size="sm"
          variant="outline"
          onClick={() => saveMutation.mutate({
            hypothesis,
            targetScope: {
              sources: scopeSources.split(",").map((s) => s.trim()).filter(Boolean),
              entities: scopeEntities.split(",").map((e) => e.trim()).filter(Boolean),
              timeRange: scopeStart && scopeEnd ? { start: scopeStart, end: scopeEnd } : undefined,
            },
          })}
          disabled={saveMutation.isPending}
        >
          {saveMutation.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
          Save Draft
        </Button>
        {hunt.status === "draft" && (
          <Button
            size="sm"
            className="bg-blue-600 hover:bg-blue-700 gap-1"
            onClick={() => startHuntMutation.mutate()}
            disabled={startHuntMutation.isPending || !hypothesis}
          >
            {startHuntMutation.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            Start Hunting
          </Button>
        )}
      </div>
    </div>
  );
}

// ── Query Builder Tab ─────────────────────────────────────────────────────────

function QueryBuilderTab({ hunt, onUpdate }: { hunt: ThreatHunt; onUpdate: () => void }) {
  const [query, setQuery] = useState("");
  const [queryType, setQueryType] = useState<"exql" | "regex" | "ioc">("exql");
  const [description, setDescription] = useState("");
  const [expandedQuery, setExpandedQuery] = useState<string | null>(null);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const executeMutation = useMutation({
    mutationFn: (data: any) =>
      apiJson<HuntQuery>(`/api/threat-hunts/${hunt.id}/queries`, "POST", data),
    onSuccess: (result) => {
      // A refused query is not a no-match: say what the engine said, not "0 result(s) found".
      if (result.error) toast({ title: "Query refused", description: result.error, variant: "destructive" });
      else toast({ title: "Query executed", description: `${result.capped ? `${result.resultCount}+` : result.resultCount} result(s) found${result.capped ? ` — the first ${result.resultCount} are kept` : ""}.` });
      queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts", hunt.id] });
      onUpdate();
      setQuery(""); setDescription("");
    },
    onError: (err: any) => {
      toast({ title: "Query failed", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const queries = hunt.queries ?? [];

  return (
    <div className="space-y-4 py-2">
      {/* Query Input */}
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <Label className="text-sm font-semibold">Query Builder</Label>
          <Select value={queryType} onValueChange={(v) => setQueryType(v as any)}>
            <SelectTrigger className="w-32 h-7 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="exql">ExQL</SelectItem>
              <SelectItem value="regex">Regex</SelectItem>
              <SelectItem value="ioc">IOC Search</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <Textarea
          className="font-mono text-sm min-h-[80px]"
          placeholder={
            queryType === "exql"
              ? "category:malware AND sourceIp:10.0.0.0/8"
              : queryType === "regex"
              ? "powershell.*-EncodedCommand"
              : "192.168.1.100 OR malicious-domain.com"
          }
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <Input
          className="text-sm"
          placeholder="Query description (optional)"
          value={description}
          onChange={(e) => setDescription(e.target.value)}
        />
        <Button
          size="sm"
          className="gap-1"
          onClick={() => executeMutation.mutate({ query, queryType, description })}
          disabled={!query || executeMutation.isPending}
        >
          {executeMutation.isPending ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Play className="h-3.5 w-3.5" />
          )}
          Execute Query
        </Button>
      </div>

      <Separator />

      {/* Query History */}
      <div>
        <Label className="text-sm font-semibold">Query History ({queries.length})</Label>
        {queries.length === 0 ? (
          <div className="text-sm text-muted-foreground mt-2 py-4 text-center">No queries executed yet.</div>
        ) : (
          <ScrollArea className="max-h-96 mt-2">
            <div className="space-y-2">
              {[...queries].reverse().map((q) => (
                <div key={q.id} className="border rounded-md overflow-hidden">
                  <div
                    className="flex items-center justify-between p-2 cursor-pointer hover:bg-muted/50"
                    onClick={() => setExpandedQuery(expandedQuery === q.id ? null : q.id)}
                  >
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <Badge variant="outline" className="text-[10px] shrink-0">{q.queryType}</Badge>
                        <code className="text-xs truncate text-muted-foreground">{q.query}</code>
                      </div>
                      {q.description && (
                        <div className="text-xs text-muted-foreground mt-0.5">{q.description}</div>
                      )}
                    </div>
                    <div className="flex items-center gap-2 shrink-0 ml-2">
                      {q.error ? (
                        <Badge variant="destructive" className="text-xs" title={q.error} data-testid={`badge-query-refused-${q.id}`}>
                          Refused — did not run
                        </Badge>
                      ) : (
                        <Badge
                          variant={q.resultCount > 0 ? "default" : "secondary"}
                          className="text-xs"
                        >
                          {q.resultCount} result{q.resultCount !== 1 ? "s" : ""}
                        </Badge>
                      )}
                      {expandedQuery === q.id ? (
                        <Minus className="h-3.5 w-3.5 text-muted-foreground" />
                      ) : (
                        <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                      )}
                    </div>
                  </div>

                  {expandedQuery === q.id && q.results && q.results.length > 0 && (
                    <div className="border-t bg-muted/30 p-2">
                      <div className="text-xs text-muted-foreground mb-1">
                        Showing first {Math.min(10, q.results.length)} of {q.resultCount} rows
                      </div>
                      <ScrollArea className="max-h-48">
                        <div className="space-y-1">
                          {q.results.slice(0, 10).map((row: any, i: number) => (
                            <div
                              key={row.id ?? `row-${i}`}
                              className="text-[10px] font-mono bg-background rounded p-1.5 border flex items-start justify-between gap-2"
                            >
                              <span className="flex-1 truncate">{row.message ?? JSON.stringify(row)}</span>
                            </div>
                          ))}
                        </div>
                      </ScrollArea>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </ScrollArea>
        )}
      </div>
    </div>
  );
}

// ── Evidence Tab ──────────────────────────────────────────────────────────────

function EvidenceTab({ hunt, onUpdate }: { hunt: ThreatHunt; onUpdate: () => void }) {
  const [addSummary, setAddSummary] = useState("");
  const [addRelevance, setAddRelevance] = useState("5");
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const addEvidenceMutation = useMutation({
    mutationFn: (data: any) =>
      apiJson(`/api/threat-hunts/${hunt.id}/evidence`, "POST", data),
    onSuccess: () => {
      toast({ title: "Evidence added" });
      queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts", hunt.id] });
      onUpdate();
      setAddSummary(""); setAddRelevance("5");
    },
    onError: (err: any) => {
      toast({ title: "Failed to add evidence", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const removeEvidenceMutation = useMutation({
    mutationFn: (evidenceId: string) =>
      apiJson(`/api/threat-hunts/${hunt.id}/evidence/${evidenceId}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts", hunt.id] });
      onUpdate();
    },
    onError: (err: any) => {
      toast({ title: "Failed to remove evidence", description: err?.message || "Operation failed", variant: "destructive" });
    },
  });

  const updateRelevanceMutation = useMutation({
    mutationFn: ({ evidenceId, relevance }: { evidenceId: string; relevance: number }) =>
      apiJson(`/api/threat-hunts/${hunt.id}/evidence/${evidenceId}`, "PATCH", { relevance }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts", hunt.id] });
      onUpdate();
    },
    onError: (err: any) => {
      toast({ title: "Failed to update relevance", description: err?.message || "Operation failed", variant: "destructive" });
    },
  });

  const analyzeMutation = useMutation({
    mutationFn: () => apiJson<{ analysis: string; analysisSource?: "model" | "rule-based"; fallbackReason?: string | null }>(`/api/threat-hunts/${hunt.id}/analyze`, "POST", {}),
    onSuccess: (data) => {
      // Say who wrote it. The toast used to read "AI analysis has been
      // generated" for the rule-based fallback too (2026-10-12).
      toast(data.analysisSource === "rule-based"
        ? { title: "Analysis complete (rule-based)", description: `No model wrote this — ${data.fallbackReason ?? "the built-in summary ran instead"}.` }
        : { title: "Analysis complete", description: "The assigned model's assessment has been saved to the hunt." });
      queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts", hunt.id] });
      onUpdate();
    },
    onError: (err: any) => {
      toast({ title: "Analysis failed", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const evidence = hunt.evidenceItems ?? [];
  const avgRelevance = evidence.length > 0
    ? (evidence.reduce((s, e) => s + e.relevance, 0) / evidence.length).toFixed(1)
    : "N/A";

  return (
    <div className="space-y-4 py-2">
      {/* Stats */}
      <div className="grid grid-cols-3 gap-3">
        <div className="bg-muted rounded-md p-3 text-center">
          <div className="text-xl font-bold">{evidence.length}</div>
          <div className="text-xs text-muted-foreground">Total Items</div>
        </div>
        <div className="bg-muted rounded-md p-3 text-center">
          <div className="text-xl font-bold">{avgRelevance}</div>
          <div className="text-xs text-muted-foreground">Avg Relevance</div>
        </div>
        <div className="bg-muted rounded-md p-3 text-center">
          <div className="text-xl font-bold">
            {evidence.filter((e) => e.relevance >= 7).length}
          </div>
          <div className="text-xs text-muted-foreground">High Relevance</div>
        </div>
      </div>

      {/* Add Evidence */}
      <div className="border rounded-md p-3 space-y-2">
        <Label className="text-xs font-semibold text-muted-foreground">ADD EVIDENCE</Label>
        <Textarea
          className="text-sm"
          placeholder="Describe this evidence item — what log entry, behavior, or indicator was observed..."
          rows={2}
          value={addSummary}
          onChange={(e) => setAddSummary(e.target.value)}
        />
        <div className="flex items-center gap-3">
          <Label className="text-xs shrink-0">Relevance (1-10):</Label>
          <Input
            type="number"
            min="1"
            max="10"
            className="w-20 text-sm"
            value={addRelevance}
            onChange={(e) => setAddRelevance(e.target.value)}
          />
          <Button
            size="sm"
            onClick={() =>
              addEvidenceMutation.mutate({
                summary: addSummary,
                relevance: parseInt(addRelevance),
              })
            }
            disabled={!addSummary || addEvidenceMutation.isPending}
            className="gap-1"
          >
            {addEvidenceMutation.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Plus className="h-3.5 w-3.5" />
            )}
            Add Evidence
          </Button>
        </div>
      </div>

      <Separator />

      {/* Evidence List */}
      <div>
        <Label className="text-sm font-semibold">Evidence Items</Label>
        {evidence.length === 0 ? (
          <div className="text-sm text-muted-foreground py-4 text-center">
            No evidence items yet. Add findings from your queries or manual observations.
          </div>
        ) : (
          <ScrollArea className="max-h-64 mt-2">
            <div className="space-y-2">
              {evidence.map((item) => (
                <div key={item.id} className="border rounded-md p-2.5 flex items-start gap-3">
                  <div className="flex-1 min-w-0">
                    <p className="text-sm">{item.summary}</p>
                    <div className="flex items-center gap-3 mt-1">
                      <span className="text-[10px] text-muted-foreground">
                        Added {timeAgo(item.addedAt)}
                      </span>
                      <div className="flex items-center gap-1">
                        <span className="text-[10px] text-muted-foreground">Relevance:</span>
                        <Input
                          type="number"
                          min="1"
                          max="10"
                          className="h-5 w-12 text-xs px-1"
                          defaultValue={item.relevance}
                          onBlur={(e) => {
                            const val = parseInt(e.target.value);
                            if (val !== item.relevance && val >= 1 && val <= 10) {
                              updateRelevanceMutation.mutate({ evidenceId: item.id, relevance: val });
                            }
                          }}
                        />
                        <span className="text-[10px] text-muted-foreground">/10</span>
                      </div>
                      <Progress value={item.relevance * 10} className="h-1.5 w-16" />
                    </div>
                  </div>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="h-6 w-6 text-muted-foreground hover:text-red-500 shrink-0"
                    onClick={() => removeEvidenceMutation.mutate(item.id)}
                    disabled={removeEvidenceMutation.isPending}
                    aria-label={`Remove evidence ${item.id}`}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              ))}
            </div>
          </ScrollArea>
        )}
      </div>

      <Separator />

      {/* AI Analysis */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <Label className="text-sm font-semibold flex items-center gap-1">
            <Brain className="h-4 w-4 text-purple-500" />
            AI Analysis
          </Label>
          <Button
            size="sm"
            variant="outline"
            className="gap-1 text-purple-600 border-purple-200 hover:bg-purple-50"
            onClick={() => analyzeMutation.mutate()}
            disabled={analyzeMutation.isPending || evidence.length === 0}
          >
            {analyzeMutation.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Brain className="h-3.5 w-3.5" />
            )}
            {analyzeMutation.isPending ? "Analyzing…" : "Analyze Evidence"}
          </Button>
        </div>

        {analyzeMutation.isPending && (
          <div className="flex items-center gap-2 text-sm text-muted-foreground p-3 bg-purple-50 dark:bg-purple-950/20 rounded-md">
            <Loader2 className="h-4 w-4 animate-spin text-purple-500" />
            AI is analyzing your evidence…
          </div>
        )}

        {hunt.aiAnalysis && !analyzeMutation.isPending && (
          <div className="bg-muted/50 rounded-md p-3 border space-y-2">
            {/* The stored text carries no source field; the rule-based fallback
                writes its own heading, which is the one durable marker. */}
            {hunt.aiAnalysis.startsWith("## Threat Hunt Analysis (Rule-Based)") && (
              <div className="text-xs rounded border border-amber-300 bg-amber-50 px-3 py-2 text-amber-900 dark:border-amber-700/60 dark:bg-amber-950/40 dark:text-amber-200" data-testid="hunt-analysis-rule-based-notice">
                <span className="font-medium">Written by the built-in rule-based summary, not a model.</span>{" "}
                Counts and relevance over the evidence you collected; run Analyze again once a model is assigned to threat analysis for a model's assessment.
              </div>
            )}
            <pre className="text-xs whitespace-pre-wrap font-sans leading-relaxed">
              {hunt.aiAnalysis}
            </pre>
          </div>
        )}

        {!hunt.aiAnalysis && !analyzeMutation.isPending && (
          <div className="text-sm text-muted-foreground text-center py-3">
            Collect evidence items then click "Analyze Evidence" to generate AI insights.
          </div>
        )}
      </div>
    </div>
  );
}

// ── Conclude Tab ──────────────────────────────────────────────────────────────

function ConcludeTab({ hunt, onUpdate }: { hunt: ThreatHunt; onUpdate: () => void }) {
  const [conclusion, setConclusion] = useState(hunt.conclusion ?? "");
  const [verdict, setVerdict] = useState<"true" | "false" | "">("");
  const [severity, setSeverity] = useState(hunt.severity ?? "medium");
  const [mitreTech, setMitreTech] = useState("");
  const [mitreMapping, setMitreMapping] = useState<string[]>(hunt.mitreMapping ?? []);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  useEffect(() => {
    setConclusion(hunt.conclusion ?? "");
    setVerdict(hunt.isTruePositive === true ? "true" : hunt.isTruePositive === false ? "false" : "");
    setSeverity(hunt.severity ?? "medium");
    setMitreMapping(hunt.mitreMapping ?? []);
  }, [hunt.id]);

  const concludeMutation = useMutation({
    mutationFn: (data: any) =>
      apiJson(`/api/threat-hunts/${hunt.id}/conclude`, "POST", data),
    onSuccess: () => {
      toast({ title: "Hunt concluded", description: "Findings have been recorded." });
      void queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts", hunt.id] });
      // The TP/month and average-duration tiles are counted server-side under
      // their own key, which ["/api/threat-hunts"] does not match (keys match
      // element-wise), so they lagged a conclusion by up to their 30s poll.
      void queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts/stats"] });
      onUpdate();
    },
    onError: (err: any) => {
      toast({ title: "Conclude failed", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const escalateMutation = useMutation({
    mutationFn: () => apiJson<{ offenseId: string; existing?: boolean }>(`/api/threat-hunts/${hunt.id}/escalate`, "POST", {}),
    onSuccess: (data) => {
      // The route finds-or-creates: a hunt that already has an offense answers
      // with it (existing:true) instead of minting a second one.
      toast(data.existing
        ? { title: "This hunt already has an offense", description: `Offense ${data.offenseId.slice(0, 8)}… is linked below — no second offense was created.` }
        : { title: "Escalated to Offense", description: `Offense ${data.offenseId.slice(0, 8)}… created.` });
      void queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts", hunt.id] });
      void queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts/stats"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/offenses"] });
      onUpdate();
    },
    onError: (err: any) => {
      toast({ title: "Escalation failed", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const addMitre = () => {
    if (mitreTech && !mitreMapping.includes(mitreTech)) {
      setMitreMapping([...mitreMapping, mitreTech]);
      setMitreTech("");
    }
  };

  const isAlreadyConcluded = hunt.status === "concluded" || hunt.status === "false_positive";

  return (
    <div className="space-y-4 py-2">
      {isAlreadyConcluded && (
        <div className="bg-green-50 dark:bg-green-950/30 border border-green-200 dark:border-green-800 rounded-md p-3">
          <div className="flex items-center gap-2 text-green-700 dark:text-green-300 text-sm font-medium">
            <CheckCircle className="h-4 w-4" />
            Hunt concluded — {hunt.isTruePositive ? "True Positive" : "False Positive"}
          </div>
          {hunt.concludedAt && (
            <div className="text-xs text-muted-foreground mt-1">
              Concluded {timeAgo(hunt.concludedAt)}
            </div>
          )}
        </div>
      )}

      {/* Conclusion */}
      <div className="space-y-1.5">
        <Label className="text-sm font-semibold">Conclusion</Label>
        <Textarea
          className="text-sm min-h-[100px]"
          placeholder="Summarize what was found, what was ruled out, and what actions were taken..."
          value={conclusion}
          onChange={(e) => setConclusion(e.target.value)}
          disabled={isAlreadyConcluded}
        />
      </div>

      {/* Verdict */}
      <div className="space-y-2">
        <Label className="text-sm font-semibold">Verdict</Label>
        <RadioGroup
          value={verdict}
          onValueChange={(v) => setVerdict(v as any)}
          className="flex gap-4"
          disabled={isAlreadyConcluded}
        >
          <div className="flex items-center gap-2">
            <RadioGroupItem value="true" id="tp" />
            <Label htmlFor="tp" className="flex items-center gap-1 cursor-pointer">
              <CheckCircle className="h-4 w-4 text-red-500" />
              True Positive
            </Label>
          </div>
          <div className="flex items-center gap-2">
            <RadioGroupItem value="false" id="fp" />
            <Label htmlFor="fp" className="flex items-center gap-1 cursor-pointer">
              <XCircle className="h-4 w-4 text-gray-500 dark:text-gray-400" />
              False Positive
            </Label>
          </div>
        </RadioGroup>
      </div>

      {/* Severity (only if TP) */}
      {verdict === "true" && (
        <div className="space-y-1.5">
          <Label className="text-sm font-semibold">Severity</Label>
          <Select value={severity} onValueChange={setSeverity} disabled={isAlreadyConcluded}>
            <SelectTrigger className="w-40">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="critical">Critical</SelectItem>
              <SelectItem value="high">High</SelectItem>
              <SelectItem value="medium">Medium</SelectItem>
              <SelectItem value="low">Low</SelectItem>
            </SelectContent>
          </Select>
        </div>
      )}

      {/* MITRE Mapping */}
      <div className="space-y-2">
        <Label className="text-sm font-semibold">MITRE ATT&amp;CK Techniques</Label>
        <div className="flex gap-2">
          <Input
            className="text-sm"
            placeholder="e.g., T1059.001"
            value={mitreTech}
            onChange={(e) => setMitreTech(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && addMitre()}
            disabled={isAlreadyConcluded}
          />
          <Button size="sm" variant="outline" onClick={addMitre} disabled={isAlreadyConcluded} aria-label="Add MITRE technique" title="Add MITRE technique">
            <Tag className="h-3.5 w-3.5" />
          </Button>
        </div>
        {mitreMapping.length > 0 && (
          <div className="flex flex-wrap gap-1">
            {mitreMapping.map((tech) => (
              <Badge key={tech} variant="secondary" className="text-xs gap-1">
                {tech}
                {!isAlreadyConcluded && (
                  <button
                    onClick={() => setMitreMapping(mitreMapping.filter((t) => t !== tech))}
                    className="ml-0.5 hover:text-red-500"
                  >
                    ×
                  </button>
                )}
              </Badge>
            ))}
          </div>
        )}
      </div>

      {/* Action Buttons */}
      {!isAlreadyConcluded && (
        <div className="flex gap-2 pt-2">
          <Button
            size="sm"
            className="gap-1"
            onClick={() =>
              concludeMutation.mutate({
                conclusion,
                isTruePositive: verdict === "true" ? true : verdict === "false" ? false : null,
                severity: verdict === "true" ? severity : undefined,
                mitreMapping,
              })
            }
            disabled={concludeMutation.isPending || !verdict}
          >
            {concludeMutation.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <CheckCircle className="h-3.5 w-3.5" />
            )}
            Close Hunt
          </Button>

          {verdict === "true" && !hunt.relatedOffenseId && (
            <Button
              size="sm"
              variant="outline"
              className="gap-1 text-red-600 border-red-200 hover:bg-red-50"
              onClick={() => escalateMutation.mutate()}
              disabled={escalateMutation.isPending}
            >
              {escalateMutation.isPending ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Link2 className="h-3.5 w-3.5" />
              )}
              Escalate to Offense
            </Button>
          )}
        </div>
      )}

      {hunt.relatedOffenseId && (
        <div className="bg-muted rounded p-2 text-xs flex items-center gap-2">
          <Link2 className="h-3.5 w-3.5 text-blue-500" />
          Linked Offense:{" "}
          <Link href={`/offenses/${hunt.relatedOffenseId}`} className="font-mono underline underline-offset-2 hover:text-foreground" data-testid="link-hunt-offense">
            {hunt.relatedOffenseId.slice(0, 16)}…
          </Link>
          <Button asChild size="sm" variant="outline" className="ml-auto h-6 gap-1 text-xs">
            <Link href={`/offenses/${hunt.relatedOffenseId}`}><ExternalLink className="h-3 w-3" /> Open Offense</Link>
          </Button>
        </div>
      )}
    </div>
  );
}

// ── Hunt Workspace ────────────────────────────────────────────────────────────

function HuntWorkspace({ hunt, onUpdate }: { hunt: ThreatHunt; onUpdate: () => void }) {
  return (
    <div className="flex-1 flex flex-col overflow-hidden">
      {/* Workspace Header */}
      <div className="border-b px-4 py-3 flex items-center justify-between shrink-0">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="font-semibold text-sm">{hunt.title}</h2>
            <Badge className={`text-xs ${statusColors[hunt.status] ?? ""}`}>
              {statusLabel(hunt.status)}
            </Badge>
            <Badge variant="outline" className="text-xs">{huntTypeLabels[hunt.huntType]}</Badge>
          </div>
          <p className="text-xs text-muted-foreground mt-0.5 line-clamp-1">{hunt.hypothesis || "No hypothesis set"}</p>
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          <div className={`w-2.5 h-2.5 rounded-full ${priorityDots[hunt.priority]}`} />
          <span className="text-xs text-muted-foreground capitalize">{hunt.priority}</span>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex-1 overflow-auto px-4 py-2">
        <Tabs defaultValue="hypothesis">
          <TabsList className="grid grid-cols-4 mb-4">
            <TabsTrigger value="hypothesis" className="text-xs gap-1">
              <FileText className="h-3.5 w-3.5" />
              Hypothesis &amp; Scope
            </TabsTrigger>
            <TabsTrigger value="queries" className="text-xs gap-1">
              <Database className="h-3.5 w-3.5" />
              Query Builder
            </TabsTrigger>
            <TabsTrigger value="evidence" className="text-xs gap-1">
              <Eye className="h-3.5 w-3.5" />
              Evidence {(hunt.evidenceItems?.length ?? 0) > 0 && `(${hunt.evidenceItems.length})`}
            </TabsTrigger>
            <TabsTrigger value="conclude" className="text-xs gap-1">
              <CheckCircle className="h-3.5 w-3.5" />
              Conclude
            </TabsTrigger>
          </TabsList>

          <TabsContent value="hypothesis">
            <HypothesisTab hunt={hunt} onUpdate={onUpdate} />
          </TabsContent>
          <TabsContent value="queries">
            <QueryBuilderTab hunt={hunt} onUpdate={onUpdate} />
          </TabsContent>
          <TabsContent value="evidence">
            <EvidenceTab hunt={hunt} onUpdate={onUpdate} />
          </TabsContent>
          <TabsContent value="conclude">
            <ConcludeTab hunt={hunt} onUpdate={onUpdate} />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function ThreatHunting({ embedded = false }: { embedded?: boolean } = {}) {
  const [selectedHuntId, setSelectedHuntId] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState("all");
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const { data: hunts = [], isLoading, isError: huntsError, refetch } = useQuery<ThreatHunt[]>({
    // Always fetch the FULL hunt set — the header stats (totalHunts, TP/month,
    // avgDuration) are global and filteredHunts applies the tab filter
    // client-side. Sending ?status= while keeping the key static meant a 30s
    // refetch (or Refresh) wrote the server-filtered subset back under this key,
    // collapsing the global stats to the active-only view. (The server param was
    // also semantically wrong: the "active" tab maps to three statuses.)
    queryKey: ["/api/threat-hunts"],
    queryFn: () => apiJson<ThreatHunt[]>(`/api/threat-hunts`),
    refetchInterval: 30_000,
  });

  // Fetch selected hunt details
  const { data: selectedHunt, isError: selectedHuntError, refetch: refetchSelected } = useQuery<ThreatHunt>({
    queryKey: ["/api/threat-hunts", selectedHuntId],
    queryFn: () => apiJson<ThreatHunt>(`/api/threat-hunts/${selectedHuntId}`),
    enabled: !!selectedHuntId,
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/threat-hunts/${id}`, "DELETE"),
    onSuccess: () => {
      toast({ title: "Hunt deleted" });
      if (selectedHuntId) setSelectedHuntId(null);
      queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts"] });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to delete hunt", variant: "destructive" });
    },
  });

  // Stats — counted server-side. The hunt list caps at 200 (updatedAt DESC), so
  // folding these over `hunts` made "Total" top out at 200 and measured the
  // true-positive rate and average duration against a moving 200-hunt window
  // rather than the programme's actual history.
  const { data: huntStats } = useQuery<{ total: number; truePositives30d: number; avgDurationHours: number }>({
    queryKey: ["/api/threat-hunts/stats"],
    queryFn: () => apiJson(`/api/threat-hunts/stats`),
    refetchInterval: 30_000,
  });
  const totalHunts = huntStats?.total;
  const truePositivesThisMonth = huntStats?.truePositives30d;
  const avgDurationHours = huntStats?.avgDurationHours ?? 0;

  const filteredHunts = statusFilter === "all"
    ? hunts
    : statusFilter === "active"
    ? hunts.filter((h) => ["active", "evidence_gathering", "analyzing"].includes(h.status))
    : hunts.filter((h) => ["concluded", "false_positive"].includes(h.status));

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="flex h-screen overflow-hidden">
        {!embedded && <SIEMNavigation title="Threat Hunting" />}

        <div className="flex-1 flex overflow-hidden">
          {/* Left Sidebar */}
          <div className="w-72 border-r flex flex-col overflow-hidden shrink-0">
            {/* Sidebar Header */}
            <div className="border-b px-3 py-3">
              <div className="flex items-center justify-between mb-3">
                <h2 className="font-bold text-sm flex items-center gap-1.5">
                  <Search className="h-4 w-4 text-blue-500" />
                  Threat Hunting
                </h2>
                <Button
                  size="sm"
                  className="h-7 px-2 text-xs gap-1 bg-blue-600 hover:bg-blue-700"
                  onClick={() => setCreateDialogOpen(true)}
                >
                  <Plus className="h-3.5 w-3.5" />
                  New Hunt
                </Button>
              </div>

              {/* Stats */}
              <div className="grid grid-cols-3 gap-1 text-center">
                <div className="bg-muted rounded p-1.5">
                  <div className="text-lg font-bold">{totalHunts ?? "—"}</div>
                  <div className="text-[10px] text-muted-foreground">Total</div>
                </div>
                <div className="bg-muted rounded p-1.5">
                  <div className="text-lg font-bold text-red-600">{truePositivesThisMonth ?? "—"}</div>
                  <div className="text-[10px] text-muted-foreground">TP/month</div>
                </div>
                <div className="bg-muted rounded p-1.5">
                  <div className="text-lg font-bold">
                    {avgDurationHours > 0 ? `${Math.round(avgDurationHours)}h` : "—"}
                  </div>
                  <div className="text-[10px] text-muted-foreground">Avg Time</div>
                </div>
              </div>
            </div>

            {/* Status Filter */}
            <div className="border-b px-3 py-2">
              <div className="flex gap-1">
                {["all", "active", "concluded"].map((f) => (
                  <button
                    key={f}
                    onClick={() => setStatusFilter(f)}
                    className={`flex-1 text-xs py-1 rounded-md capitalize transition-colors ${
                      statusFilter === f
                        ? "bg-blue-600 text-zinc-50"
                        : "text-muted-foreground hover:bg-muted"
                    }`}
                  >
                    {f}
                  </button>
                ))}
              </div>
            </div>

            {/* Hunt List */}
            <ScrollArea className="flex-1">
              {huntsError ? (
                <div className="p-4">
                  <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400 text-xs">
                    Failed to load hunts. Please refresh the page.
                  </div>
                </div>
              ) : isLoading ? (
                <div className="flex items-center justify-center py-10">
                  <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
                </div>
              ) : filteredHunts.length === 0 ? (
                <div className="text-center text-muted-foreground text-xs py-8 px-3">
                  No hunts found. Create a new hunt to get started.
                </div>
              ) : (
                <div className="divide-y">
                  {filteredHunts.map((hunt) => (
                    <div
                      key={hunt.id}
                      className={`px-3 py-2.5 cursor-pointer hover:bg-muted/50 transition-colors ${
                        selectedHuntId === hunt.id ? "bg-muted" : ""
                      }`}
                      onClick={() => setSelectedHuntId(hunt.id)}
                    >
                      <div className="flex items-start gap-2">
                        <div className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${priorityDots[hunt.priority]}`} />
                        <div className="flex-1 min-w-0">
                          <div className="text-xs font-medium truncate">{hunt.title}</div>
                          <div className="flex items-center gap-1.5 mt-0.5">
                            <Badge className={`text-[10px] h-4 ${statusColors[hunt.status] ?? ""}`}>
                              {statusLabel(hunt.status)}
                            </Badge>
                            <span className="text-[10px] text-muted-foreground">
                              {timeAgo(hunt.updatedAt)}
                            </span>
                          </div>
                          {hunt.assignedTo && (
                            <div className="text-[10px] text-muted-foreground mt-0.5 truncate">
                              {hunt.assignedTo}
                            </div>
                          )}
                        </div>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-6 w-6 shrink-0 text-muted-foreground hover:text-red-500"
                          aria-label={`Delete hunt ${hunt.title}`}
                          onClick={(e) => { e.stopPropagation(); if (confirm(`Delete hunt "${hunt.title}"? This cannot be undone.`)) deleteMutation.mutate(hunt.id); }}
                          disabled={deleteMutation.isPending && deleteMutation.variables === hunt.id}
                        >
                          <Trash2 className="h-3 w-3" />
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </ScrollArea>

            <div className="border-t p-2">
              <Button
                size="sm"
                variant="ghost"
                className="w-full text-xs gap-1"
                onClick={() => refetch()}
              >
                <RefreshCw className="h-3 w-3" />
                Refresh
              </Button>
            </div>
          </div>

          {/* Main Workspace */}
          {selectedHuntError ? (
            <div className="flex-1 p-6">
              <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
                Failed to load hunt details. Please refresh the page.
              </div>
            </div>
          ) : selectedHunt ? (
            <HuntWorkspace
              hunt={selectedHunt}
              onUpdate={() => {
                refetchSelected();
                queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts"] });
              }}
            />
          ) : (
            <div className="flex-1 flex items-center justify-center text-muted-foreground">
              <div className="text-center space-y-3">
                <Search className="h-14 w-14 mx-auto opacity-20" />
                <div className="font-medium">Select a hunt or create a new one</div>
                <div className="text-sm">
                  Use the Threat Hunting Workbench to investigate hypotheses,
                  <br />run queries, collect evidence, and conclude findings.
                </div>
                <Button
                  size="sm"
                  className="bg-blue-600 hover:bg-blue-700 gap-1"
                  onClick={() => setCreateDialogOpen(true)}
                >
                  <Plus className="h-3.5 w-3.5" />
                  New Threat Hunt
                </Button>
              </div>
            </div>
          )}
        </div>

        {/* Create Dialog */}
        <CreateHuntDialog
          open={createDialogOpen}
          onClose={() => setCreateDialogOpen(false)}
          onCreate={(hunt) => {
            queryClient.invalidateQueries({ queryKey: ["/api/threat-hunts"] });
            setSelectedHuntId(hunt.id);
          }}
        />
      </div>
    </RoleGuard>
  );
}
