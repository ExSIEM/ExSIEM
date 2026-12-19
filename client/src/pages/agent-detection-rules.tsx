import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { AiDraftButton } from "@/components/AiDraftButton";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiJson, queryClient } from "@/lib/queryClient";
import { Radar, Cpu, ScrollText, Trash2, Plus, Info } from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";

interface AgentDetectionRule {
  id: string;
  name: string;
  severity: string;
  target: "process" | "log";
  mitre?: string | null;
  enabled: boolean;
  definition: any;
  source?: string | null;
  createdAt?: string;
}

const SEVERITIES = ["critical", "high", "medium", "low"];

// A single-shot process rule example.
const PROCESS_EXAMPLE = JSON.stringify(
  {
    id: "susp_wget_pipe",
    name: "wget piped to shell",
    severity: "high",
    target: "process",
    match: { any: [{ field: "cmd", regex: "wget\\s+http.*\\|\\s*(ba)?sh", nocase: true }] },
    mitre: "T1059.004",
  },
  null,
  2,
);

// A thresholded log rule example (brute force).
const LOG_EXAMPLE = JSON.stringify(
  {
    id: "ssh_brute_force",
    name: "SSH brute force",
    severity: "high",
    target: "log",
    match: { any: [{ field: "line", contains: "Failed password", nocase: true }] },
    threshold: { count: 5, windowSecs: 60 },
    mitre: "T1110",
  },
  null,
  2,
);

function severityVariant(sev: string): "destructive" | "default" | "secondary" {
  if (sev === "critical" || sev === "high") return "destructive";
  if (sev === "medium") return "default";
  return "secondary";
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function AgentDetectionRules({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();

  const { data: rules = [], isLoading, isError } = useQuery<AgentDetectionRule[]>({
    queryKey: ["/api/agent-detection-rules"],
  });

  const [name, setName] = useState("");
  const [target, setTarget] = useState<"process" | "log">("process");
  const [severity, setSeverity] = useState("high");
  const [mitre, setMitre] = useState("");
  const [json, setJson] = useState(PROCESS_EXAMPLE);
  const [error, setError] = useState<string | null>(null);

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ["/api/agent-detection-rules"] });

  const createMutation = useMutation({
    mutationFn: (data: any) => apiJson<AgentDetectionRule>("/api/agent-detection-rules", "POST", data),
    onSuccess: () => {
      invalidate();
      toast({ title: "Rule added", description: "Endpoint agents will pull it on their next check-in." });
    },
    onError: (err: any) => setError(err?.message || "Server rejected the rule"),
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => apiJson(`/api/agent-detection-rules/${id}`, "PATCH", { enabled }),
    onSuccess: () => invalidate(),
    onError: (err: any) => toast({ title: "Error", description: err?.message || "Failed to update rule", variant: "destructive" }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/agent-detection-rules/${id}`, "DELETE"),
    onSuccess: () => {
      invalidate();
      toast({ title: "Rule deleted" });
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || "Failed to delete rule", variant: "destructive" }),
  });

  const onTargetChange = (t: "process" | "log") => {
    setTarget(t);
    // Swap the example so the JSON matches the selected target.
    if (t === "log" && (json === PROCESS_EXAMPLE || !json.trim())) setJson(LOG_EXAMPLE);
    if (t === "process" && (json === LOG_EXAMPLE || !json.trim())) setJson(PROCESS_EXAMPLE);
  };

  const submit = () => {
    setError(null);
    let parsed: any;
    try {
      parsed = JSON.parse(json);
    } catch (e: any) {
      setError(`Invalid JSON: ${e.message}`);
      return;
    }
    createMutation.mutate(
      {
        name: name.trim() || parsed?.name || "detection rule",
        target,
        severity,
        mitre: mitre.trim() || parsed?.mitre || undefined,
        definition: parsed,
      },
      { onSuccess: () => { setName(""); setMitre(""); } },
    );
  };

  return (
    <RoleGuard minimum="content_developer" fallback="page">
      <div>
        {!embedded && <SIEMNavigation title="Agent Detection Rules" icon={Radar} />}
        <div className="max-w-6xl mx-auto p-6 space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2"><Info className="h-4 w-4" /> How this works</CardTitle>
              <CardDescription>
                Endpoint agents pull these rules and evaluate them <strong>locally</strong> — against new processes and the
                log lines they already tail — so a high-confidence threat is flagged <strong>on the endpoint even when the
                manager is offline</strong>, and the verdict syncs on reconnect (agents need <code>enableLocalDetection</code>,
                on by default). A match raises a <code>pre-detection</code> / <code>detection</code> event that surfaces in the
                normal alert and log pipeline. Rules are regex / substring / exact matches with an optional threshold
                (N matches in a time window, e.g. brute force). Eleven built-in process rules ship by default; these ADD to them.
              </CardDescription>
            </CardHeader>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                {target === "process" ? <Cpu className="h-4 w-4" /> : <ScrollText className="h-4 w-4" />} Add detection rule
              </CardTitle>
              <CardDescription>Compact JSON rule (id, name, target, match, optional threshold + mitre). Validated on save.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <AiDraftButton kind="agent_detection_rule" what="agent detection rule" size="sm"
                example="A Word or Excel process starting PowerShell or cmd on a workstation"
                onApply={(d) => { setName(String(d.name ?? "")); setTarget(d.target === "log" ? "log" : "process"); setSeverity(String(d.severity ?? "high")); setMitre(String(d.mitre ?? "")); setJson(String(d.json ?? "")); setError(null); }} />
              <div className="grid md:grid-cols-4 gap-3">
                <div>
                  <Label htmlFor="ruleName">Name</Label>
                  <Input id="ruleName" value={name} onChange={(e) => setName(e.target.value)} placeholder="defaults to rule.name" data-testid="input-rule-name" />
                </div>
                <div>
                  <Label>Target</Label>
                  <Select value={target} onValueChange={(v) => onTargetChange(v as "process" | "log")}>
                    <SelectTrigger data-testid="select-rule-target"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="process">process</SelectItem>
                      <SelectItem value="log">log</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Label>Severity</Label>
                  <Select value={severity} onValueChange={setSeverity}>
                    <SelectTrigger data-testid="select-rule-severity"><SelectValue /></SelectTrigger>
                    <SelectContent>{SEVERITIES.map((s) => <SelectItem key={s} value={s}>{s}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
                <div>
                  <Label htmlFor="ruleMitre">MITRE (optional)</Label>
                  <Input id="ruleMitre" value={mitre} onChange={(e) => setMitre(e.target.value)} placeholder="e.g. T1110" data-testid="input-rule-mitre" />
                </div>
              </div>
              <div>
                <Label htmlFor="ruleJson">Rule JSON</Label>
                <Textarea id="ruleJson" value={json} onChange={(e) => setJson(e.target.value)} rows={12} className="font-mono text-xs" data-testid="textarea-rule-json" />
              </div>
              {error && <p className="text-sm text-red-600 dark:text-red-400" data-testid="text-rule-error">{error}</p>}
              <Button onClick={submit} disabled={createMutation.isPending} data-testid="button-add-rule">
                <Plus className="h-4 w-4 mr-1" /> Validate &amp; add rule
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Managed rules ({rules.length})</CardTitle>
              <CardDescription>Disable a rule to stop distributing it without deleting it. Built-in process rules always ship in addition to these.</CardDescription>
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <p className="text-sm text-muted-foreground">Loading…</p>
              ) : isError ? (
                <p className="text-sm text-red-600">Failed to load detection rules.</p>
              ) : rules.length === 0 ? (
                <p className="text-sm text-muted-foreground">No custom detection rules yet. Add a process or log rule above.</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Target</TableHead>
                      <TableHead>Name</TableHead>
                      <TableHead>MITRE</TableHead>
                      <TableHead>Threshold</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Enabled</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((r) => (
                      <TableRow key={r.id} data-testid={`row-rule-${r.id}`}>
                        <TableCell><Badge variant="outline">{r.target}</Badge></TableCell>
                        <TableCell className="font-medium">{r.name}</TableCell>
                        <TableCell className="font-mono text-xs">{r.mitre || "—"}</TableCell>
                        <TableCell className="font-mono text-xs">
                          {r.definition?.threshold ? `${r.definition.threshold.count}/${r.definition.threshold.windowSecs}s` : "—"}
                        </TableCell>
                        <TableCell><Badge variant={severityVariant(r.severity)}>{r.severity}</Badge></TableCell>
                        <TableCell>
                          <Switch
                            checked={r.enabled}
                            onCheckedChange={(enabled) => toggleMutation.mutate({ id: r.id, enabled })}
                            data-testid={`switch-enabled-${r.id}`}
                          />
                        </TableCell>
                        <TableCell className="text-right">
                          <Button variant="ghost" size="sm" onClick={() => { if (confirm(`Delete detection rule "${r.name}"? This cannot be undone.`)) deleteMutation.mutate(r.id); }} aria-label={`Delete detection rule ${r.id}`} data-testid={`button-delete-${r.id}`}>
                            <Trash2 className="h-4 w-4 text-red-600" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </RoleGuard>
  );
}
