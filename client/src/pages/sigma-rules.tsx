import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { PageContainer } from "@/components/layout/PageContainer";
import { Button } from "@/components/ui/button";
import { AiDraftButton } from "@/components/AiDraftButton";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import {
  FileCode2, Upload, List, Eye, Trash2, RefreshCw, Loader2,
  Shield, AlertTriangle, CheckCircle, ExternalLink, BarChart3,
} from "lucide-react";
import { RoleGuard } from "@/components/RoleGuard";

// ── Types ─────────────────────────────────────────────────────────────────────

interface SigmaImportResult {
  imported: number;
  skipped: number;
  /** Per-rule messages ("Rule \"x\": …"), not a count. */
  errors: string[];
  /** What conversion dropped per rule — a negation the flat engine cannot express. */
  warnings: string[];
  /** Whether the imported rules went live; false unless "enable on import" was chosen. */
  enabled?: boolean;
}

interface PreviewRule {
  sigma: {
    title: string;
    id?: string;
    status?: string;
    description?: string;
    level?: string;
    tags?: string[];
    logsource?: { category?: string; product?: string };
  };
  // Optional: the server omits `converted` and returns `error` for rules it
  // can't convert (e.g. an unsupported condition). The UI must guard on this.
  converted?: {
    name: string;
    description?: string;
    outputSeverity: string;
    outputCategory: string;
    mitreTechniqueIds?: string[];
    conditions: any[];
  };
  error?: string;
  /** What conversion dropped for this rule (the import will carry the same). */
  warnings?: string[];
}

interface CorrelationRule {
  id: string;
  name: string;
  description?: string;
  outputSeverity: string;
  outputCategory: string;
  isEnabled: boolean;
  mitreTechniqueIds?: string[];
  ruleLogic?: {
    sigmaId?: string;
    sigmaStatus?: string;
    sigmaAuthor?: string;
    tags?: string[];
  };
  createdAt: string;
  triggerCount?: number;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const severityColor: Record<string, string> = {
  critical: "bg-red-500/20 text-red-400 border-red-500/30",
  high:     "bg-orange-500/20 text-orange-400 border-orange-500/30",
  medium:   "bg-yellow-500/20 text-yellow-400 border-yellow-500/30",
  low:      "bg-blue-500/20 text-blue-400 border-blue-500/30",
};

const EXAMPLE_SIGMA = `title: Suspicious PowerShell Encoded Command
id: abc123-def456-ghi789
status: stable
description: Detects suspicious PowerShell encoded commands used for defense evasion
author: SigmaHQ
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains|all:
      - 'powershell'
      - '-encodedcommand'
  condition: selection
falsepositives:
  - Legitimate administration scripts
level: high
tags:
  - attack.execution
  - attack.t1059.001
  - attack.defense_evasion
  - attack.t1027`;

// ── Main Component ─────────────────────────────────────────────────────────────

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function SigmaRulesPage({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no page header, so there is nothing to leave out
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [yamlInput, setYamlInput] = useState("");
  const [previewRules, setPreviewRules] = useState<PreviewRule[] | null>(null);
  const [activeTab, setActiveTab] = useState("import");
  // Imported rules are DISABLED for review unless this is ticked: a pasted
  // pack of hundreds of community rules used to go live at once.
  const [enableOnImport, setEnableOnImport] = useState(false);
  // The last import's full result — every error and warning message, not "N errors".
  const [lastImport, setLastImport] = useState<SigmaImportResult | null>(null);

  // ── Queries ──────────────────────────────────────────────────────────────────

  const { data: sigmaRulesData, isLoading: isLoadingRules, isError: sigmaRulesError, refetch: refetchRules } = useQuery<{ rules: CorrelationRule[] }>({
    queryKey: ["/api/siem/sigma/rules"],
    queryFn: () => apiJson("/api/siem/sigma/rules"),
  });

  const sigmaRules = sigmaRulesData?.rules ?? [];

  // ── Mutations ────────────────────────────────────────────────────────────────

  const previewMutation = useMutation({
    mutationFn: (yaml: string) =>
      apiJson<{ rules: PreviewRule[] }>("/api/siem/sigma/preview", "POST", { yaml }),
    onSuccess: (data) => {
      setPreviewRules(data.rules);
      toast({ title: "Preview ready", description: `${data.rules.length} rule(s) parsed successfully.` });
    },
    onError: (err: any) => {
      toast({ variant: "destructive", title: "Parse error", description: err.message });
    },
  });

  const importMutation = useMutation({
    mutationFn: ({ yaml, enableOnImport }: { yaml: string; enableOnImport: boolean }) =>
      apiJson<SigmaImportResult>("/api/siem/sigma/import", "POST", { yaml, enableOnImport }),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/sigma/rules"] });
      setLastImport(data);
      const parts: string[] = [];
      if (data.imported > 0) parts.push(`${data.imported} imported ${data.enabled ? "and enabled" : "(disabled, for review)"}`);
      if (data.skipped > 0) parts.push(`${data.skipped} skipped (duplicate)`);
      if (data.errors.length > 0) parts.push(`${data.errors.length} failed`);
      if ((data.warnings?.length ?? 0) > 0) parts.push(`${data.warnings.length} imported wider than written`);
      toast({
        title: "Import complete — details below",
        description: parts.join(", "),
        variant: data.errors.length > 0 && data.imported === 0 ? "destructive" : "default",
      });
      if (data.imported > 0 && data.errors.length === 0 && (data.warnings?.length ?? 0) === 0) {
        setActiveTab("imported");
        setYamlInput("");
        setPreviewRules(null);
      }
    },
    onError: (err: any) => {
      toast({ variant: "destructive", title: "Import failed", description: err.message });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/siem/sigma/rules/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/sigma/rules"] });
      toast({ title: "Rule deleted", description: "Sigma rule removed from correlation rules." });
    },
    onError: (err: any) => {
      toast({ variant: "destructive", title: "Delete failed", description: err.message });
    },
  });

  // ── Stats ─────────────────────────────────────────────────────────────────────

  const severityCounts = sigmaRules.reduce<Record<string, number>>((acc, r) => {
    const sev = r.outputSeverity || "medium";
    acc[sev] = (acc[sev] || 0) + 1;
    return acc;
  }, {});

  // ── Render ────────────────────────────────────────────────────────────────────

  return (
    <PageContainer wide>
      {/* Header */}
      <div className="flex items-start justify-between">
        <div className="space-y-1">
          <div className="flex items-center gap-3">
            <FileCode2 className="h-7 w-7 text-cyan-400" />
            <h1 className="text-2xl font-bold tracking-tight">Sigma Rule Importer</h1>
          </div>
          <p className="text-muted-foreground">
            Import community detection rules from SigmaHQ — the open-source SIEM detection standard.{" "}
            <span className="text-cyan-400 cursor-default">Browse SigmaHQ Rules</span>
          </p>
        </div>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <Card className="col-span-1">
          <CardContent className="p-4">
            <div className="text-xs text-muted-foreground mb-1">Total Imported</div>
            <div className="text-2xl font-bold text-cyan-400">{sigmaRules.length}</div>
          </CardContent>
        </Card>
        {(["critical", "high", "medium", "low"] as const).map((sev) => (
          <Card key={sev}>
            <CardContent className="p-4">
              <div className="text-xs text-muted-foreground mb-1 capitalize">{sev}</div>
              <div className="text-2xl font-bold">{severityCounts[sev] ?? 0}</div>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* The last import, in full: every rule that failed and why, every rule
          that imported wider than written and why. A count told the operator
          nothing they could act on. */}
      {lastImport && (
        <Card className={(lastImport.errors.length || lastImport.warnings?.length) ? "border-amber-500/40" : "border-green-500/30"} data-testid="sigma-import-result">
          <CardHeader className="pb-2">
            <CardTitle className="text-base flex items-center gap-2">
              {lastImport.errors.length || lastImport.warnings?.length ? <AlertTriangle className="h-4 w-4 text-amber-500" /> : <CheckCircle className="h-4 w-4 text-green-500" />}
              Last import: {lastImport.imported} imported {lastImport.enabled ? "and enabled" : "— disabled, for review"}
              {lastImport.skipped > 0 ? `, ${lastImport.skipped} skipped as duplicates` : ""}
            </CardTitle>
            <CardDescription>
              {lastImport.enabled
                ? "The imported rules are live. Review them on the Imported Rules tab."
                : "The imported rules are disabled until you enable them from Correlation Rules; tick \"Enable imported rules immediately\" to import live."}
            </CardDescription>
          </CardHeader>
          {(lastImport.errors.length > 0 || (lastImport.warnings?.length ?? 0) > 0) && (
            <CardContent className="space-y-3 text-sm">
              {lastImport.errors.length > 0 && (
                <div data-testid="sigma-import-errors">
                  <div className="text-xs uppercase tracking-wider text-red-400 mb-1">Not imported ({lastImport.errors.length})</div>
                  <ul className="space-y-1">
                    {lastImport.errors.map((e, i) => <li key={i} className="text-red-400 font-mono text-xs break-words">{e}</li>)}
                  </ul>
                </div>
              )}
              {(lastImport.warnings?.length ?? 0) > 0 && (
                <div data-testid="sigma-import-warnings">
                  <div className="text-xs uppercase tracking-wider text-amber-400 mb-1">Imported wider than written ({lastImport.warnings.length})</div>
                  <ul className="space-y-1">
                    {lastImport.warnings.map((w, i) => <li key={i} className="text-amber-300 font-mono text-xs break-words">{w}</li>)}
                  </ul>
                </div>
              )}
            </CardContent>
          )}
        </Card>
      )}

      {/* Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="bg-muted border border-border">
          <TabsTrigger value="import" className="data-[state=active]:bg-cyan-600">
            <Upload className="h-4 w-4 mr-2" />
            Import Rules
          </TabsTrigger>
          <TabsTrigger value="imported" className="data-[state=active]:bg-cyan-600">
            <List className="h-4 w-4 mr-2" />
            Imported Rules
            {sigmaRules.length > 0 && (
              <Badge className="ml-2 bg-cyan-600/30 text-cyan-300 text-xs">{sigmaRules.length}</Badge>
            )}
          </TabsTrigger>
        </TabsList>

        {/* ── Import Tab ── */}
        <TabsContent value="import" className="space-y-4 mt-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-foreground flex items-center gap-2">
                <Upload className="h-5 w-5 text-cyan-400" />
                Paste Sigma YAML
              </CardTitle>
              <CardDescription className="text-muted-foreground">
                Paste one or more Sigma rules (separated by --- for multiple docs). You can find
                community rules at the SigmaHQ GitHub repository.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <AiDraftButton kind="sigma_rule" what="Sigma rule" size="sm"
                example="PowerShell started with an encoded command on a Windows host"
                onApply={(d) => { setYamlInput(String(d.yaml ?? "")); setPreviewRules(null); }} />
              <Textarea
                className="font-mono text-xs min-h-[280px] resize-y"
                // A SHORT hint, not the whole example. Rendering the full 22-line
                // EXAMPLE_SIGMA as placeholder made an empty editor look
                // pre-populated: the ghost text read as a loaded rule while
                // Preview/Import stayed correctly disabled on the empty controlled
                // value, so the sample workflow looked broken (Build 50 audit,
                // B50-UI-008). Load Example fills the real value.
                placeholder={'Paste one or more Sigma rules in YAML (--- separated), or choose "Load Example" below.'}
                value={yamlInput}
                onChange={(e) => {
                  setYamlInput(e.target.value);
                  setPreviewRules(null);
                }}
              />
              <label className="flex items-center gap-2 text-sm cursor-pointer select-none">
                <input
                  type="checkbox"
                  className="h-4 w-4"
                  checked={enableOnImport}
                  onChange={(e) => setEnableOnImport(e.target.checked)}
                  data-testid="checkbox-enable-on-import"
                />
                <span>
                  Enable imported rules immediately
                  <span className="text-muted-foreground"> — otherwise they import disabled, to be reviewed and enabled from Correlation Rules</span>
                </span>
              </label>
              <div className="flex gap-3">
                <Button
                  variant="outline"
                  
                  onClick={() => previewMutation.mutate(yamlInput)}
                  disabled={!yamlInput.trim() || previewMutation.isPending}
                >
                  {previewMutation.isPending ? (
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                  ) : (
                    <Eye className="h-4 w-4 mr-2" />
                  )}
                  Preview
                </Button>
                <RoleGuard minimum="content_developer">
                  <Button
                    className="bg-cyan-600 hover:bg-cyan-700 text-zinc-50"
                    onClick={() => importMutation.mutate({ yaml: yamlInput, enableOnImport })}
                    disabled={!yamlInput.trim() || importMutation.isPending}
                  >
                    {importMutation.isPending ? (
                      <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                    ) : (
                      <Upload className="h-4 w-4 mr-2" />
                    )}
                    Import
                  </Button>
                </RoleGuard>
                <Button
                  variant="ghost"
                  className="text-muted-foreground hover:text-foreground"
                  onClick={() => {
                    setYamlInput(EXAMPLE_SIGMA);
                    setPreviewRules(null);
                  }}
                >
                  Load Example
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* Preview Results */}
          {previewRules && previewRules.length > 0 && (
            <Card className="border-cyan-500/30">
              <CardHeader>
                <CardTitle className="text-foreground flex items-center gap-2">
                  <Eye className="h-5 w-5 text-cyan-400" />
                  Preview — {previewRules.length} rule{previewRules.length !== 1 ? "s" : ""} detected
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {previewRules.map((preview) => (
                  !preview.converted ? (
                    // The server returns { sigma, error } (no `converted`) for a rule
                    // it can't convert; accessing preview.converted.* here previously
                    // threw a TypeError and blanked the whole preview panel.
                    <div
                      key={preview.sigma?.id ?? preview.sigma?.title}
                      className="border border-red-500/30 rounded-lg p-4 space-y-1 bg-muted/40"
                    >
                      <div className="font-semibold text-foreground">{preview.sigma?.title ?? "Unparseable Sigma rule"}</div>
                      <div className="text-sm text-red-400">{(preview as any).error ?? "This rule could not be converted to a correlation rule."}</div>
                    </div>
                  ) : (
                  <div
                    key={preview.sigma?.id ?? preview.sigma?.title}
                    className="border border-border rounded-lg p-4 space-y-3 bg-muted/40"
                  >
                    <div className="flex items-start justify-between gap-4">
                      <div>
                        <div className="font-semibold text-foreground">{preview.sigma.title}</div>
                        {preview.sigma.id && (
                          <div className="text-xs text-muted-foreground font-mono">{preview.sigma.id}</div>
                        )}
                        {preview.sigma.description && (
                          <div className="text-sm text-muted-foreground mt-1">{preview.sigma.description}</div>
                        )}
                      </div>
                      <div className="flex gap-2 shrink-0">
                        {preview.converted.outputSeverity && (
                          <Badge
                            className={`text-xs border ${severityColor[preview.converted.outputSeverity] ?? severityColor.medium}`}
                          >
                            {preview.converted.outputSeverity}
                          </Badge>
                        )}
                        {preview.sigma.status && (
                          <Badge className="text-xs bg-muted text-foreground/80 border-border">
                            {preview.sigma.status}
                          </Badge>
                        )}
                      </div>
                    </div>

                    <div className="grid grid-cols-2 gap-3 text-sm">
                      <div>
                        <span className="text-muted-foreground">Category: </span>
                        <span className="text-foreground">{preview.converted.outputCategory}</span>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Conditions: </span>
                        <span className="text-foreground">{preview.converted.conditions?.length ?? 0}</span>
                      </div>
                    </div>

                    {preview.converted.mitreTechniqueIds && preview.converted.mitreTechniqueIds.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {preview.converted.mitreTechniqueIds.map((tid) => (
                          <Badge key={tid} className="text-xs bg-purple-500/20 text-purple-300 border-purple-500/30">
                            {tid}
                          </Badge>
                        ))}
                      </div>
                    )}

                    {preview.converted.conditions && preview.converted.conditions.length > 0 && (
                      <div className="space-y-1">
                        <div className="text-xs text-muted-foreground uppercase tracking-wider">Conditions</div>
                        <div className="space-y-1">
                          {preview.converted.conditions.slice(0, 5).map((c: any, ci: number) => (
                            <div key={`${c.field}-${c.operator}-${ci}`} className="text-xs font-mono bg-muted rounded px-2 py-1 text-foreground/80">
                              <span className="text-cyan-400">{c.field}</span>
                              {" "}<span className="text-yellow-400">{c.operator}</span>
                              {" "}<span className="text-green-400">"{c.value}"</span>
                            </div>
                          ))}
                          {preview.converted.conditions.length > 5 && (
                            <div className="text-xs text-muted-foreground pl-2">
                              …and {preview.converted.conditions.length - 5} more condition(s)
                            </div>
                          )}
                        </div>
                      </div>
                    )}

                    {(preview.warnings?.length ?? 0) > 0 && (
                      <div className="rounded border border-amber-500/40 bg-amber-500/10 p-2 space-y-1" data-testid="sigma-preview-warnings">
                        <div className="text-xs uppercase tracking-wider text-amber-400 flex items-center gap-1"><AlertTriangle className="h-3 w-3" /> Imports wider than written</div>
                        {preview.warnings!.map((w, i) => <div key={i} className="text-xs text-amber-300 break-words">{w}</div>)}
                      </div>
                    )}
                  </div>
                  )
                ))}
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* ── Imported Rules Tab ── */}
        <TabsContent value="imported" className="mt-4">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="text-foreground flex items-center gap-2">
                    <List className="h-5 w-5 text-cyan-400" />
                    Imported Sigma Rules
                  </CardTitle>
                  <CardDescription className="text-muted-foreground">
                    Correlation rules imported from SigmaHQ community detections.
                  </CardDescription>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  
                  onClick={() => refetchRules()}
                  disabled={isLoadingRules}
                >
                  {isLoadingRules ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <RefreshCw className="h-4 w-4" />
                  )}
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {sigmaRulesError ? (
                <div className="text-center py-8 text-red-500">
                  <p>Failed to load sigma rules. Please refresh the page.</p>
                </div>
              ) : isLoadingRules ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-6 w-6 animate-spin text-cyan-400" />
                </div>
              ) : sigmaRules.length === 0 ? (
                <div className="text-center py-12 text-muted-foreground">
                  <FileCode2 className="h-12 w-12 mx-auto mb-3 opacity-30" />
                  <div className="text-lg font-medium">No Sigma rules imported yet</div>
                  <div className="text-sm mt-1">Use the Import tab to paste Sigma YAML rules.</div>
                </div>
              ) : (
                <div className="space-y-2">
                  {sigmaRules.map((rule) => (
                    <div
                      key={rule.id}
                      className="flex items-center gap-4 border border-white/10 rounded-lg p-4 hover:border-white/20 transition-colors"
                    >
                      <Shield className="h-5 w-5 text-cyan-400 shrink-0" />
                      <div className="flex-1 min-w-0">
                        <div className="font-medium text-foreground truncate">{rule.name}</div>
                        <div className="text-xs text-muted-foreground mt-0.5 flex items-center gap-3">
                          {rule.ruleLogic?.sigmaId && (
                            <span className="font-mono">{rule.ruleLogic.sigmaId}</span>
                          )}
                          <span>{rule.outputCategory}</span>
                          {rule.ruleLogic?.sigmaAuthor && (
                            <span>by {rule.ruleLogic.sigmaAuthor}</span>
                          )}
                        </div>
                        {rule.description && (
                          <div className="text-xs text-muted-foreground mt-1 line-clamp-2">{rule.description}</div>
                        )}
                        {rule.mitreTechniqueIds && rule.mitreTechniqueIds.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-2">
                            {rule.mitreTechniqueIds.slice(0, 4).map((tid) => (
                              <Badge key={tid} className="text-xs bg-purple-500/20 text-purple-300 border-purple-500/30">
                                {tid}
                              </Badge>
                            ))}
                            {rule.mitreTechniqueIds.length > 4 && (
                              <Badge className="text-xs bg-muted text-muted-foreground">
                                +{rule.mitreTechniqueIds.length - 4}
                              </Badge>
                            )}
                          </div>
                        )}
                      </div>
                      <div className="flex items-center gap-3 shrink-0">
                        <Badge
                          className={`text-xs border ${severityColor[rule.outputSeverity] ?? severityColor.medium}`}
                        >
                          {rule.outputSeverity}
                        </Badge>
                        {rule.isEnabled ? (
                          <CheckCircle className="h-4 w-4 text-green-400" />
                        ) : (
                          <AlertTriangle className="h-4 w-4 text-yellow-400" />
                        )}
                        <RoleGuard minimum="content_developer">
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-red-400 hover:text-red-300 hover:bg-red-500/10 h-8 w-8 p-0"
                            onClick={() => { if (confirm(`Delete Sigma rule "${rule.name}"? This cannot be undone.`)) deleteMutation.mutate(rule.id); }}
                            disabled={deleteMutation.isPending && deleteMutation.variables === rule.id}
                            aria-label={`Delete sigma rule ${rule.id}`}
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </RoleGuard>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </PageContainer>
  );
}
