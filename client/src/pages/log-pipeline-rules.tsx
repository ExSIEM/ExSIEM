import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { Checkbox } from "@/components/ui/checkbox";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiJson, queryClient } from "@/lib/queryClient";
import { Filter, Trash2, Plus, Info, ArrowUp, ArrowDown, AlertTriangle } from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";

interface PipelineRule {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  definition: any;
  source?: string | null;
  createdAt?: string;
  // Set by GET /api/log-pipeline-rules on an ENABLED rule whose stored JSON no
  // longer passes the validator, so agents skip it on every config pull. It is
  // the validator's own reason, verbatim. Absent = the rule is being shipped
  // (or is switched off). Without this the table cannot tell the two apart, and
  // a skipped `redact` rule reads as protecting data it is not touching.
  rejectedReason?: string;
}

type ActionType = "drop" | "sample" | "redact" | "enrich";

// Built-in redaction pattern-set names — mirror agent/exsiem-logpipe.js.
const REDACTION_SETS = ["email", "ipv4", "credit-card", "jwt", "aws-key", "secret"];

function actionSummary(def: any): string {
  const a = def?.action || {};
  if (a.type === "drop") return "drop";
  if (a.type === "sample") return `sample rate=${a.rate}`;
  if (a.type === "redact") return `redact [${(a.patterns || []).join(", ")}]`;
  if (a.type === "enrich") {
    const tags = a.tags ? Object.keys(a.tags).length : 0;
    const fields = a.fields ? Object.keys(a.fields).length : 0;
    return `enrich (${tags} tag${tags === 1 ? "" : "s"}, ${fields} field${fields === 1 ? "" : "s"})`;
  }
  return "—";
}

function matchSummary(def: any): string {
  const m = def?.match || {};
  const parts: string[] = [];
  if (m.source) parts.push(`source=${m.source}`);
  if (m.category) parts.push(`category=${m.category}`);
  if (m.level) parts.push(`level=${m.level}`);
  if (m.messageRegex) parts.push(`msg~/${m.messageRegex}/`);
  if (m.field?.name) parts.push(`${m.field.name}~/${m.field.regex}/`);
  return parts.length ? parts.join(" ∧ ") : "all events";
}

// Parse "key=value" lines into a flat object (values kept as strings).
function parseKv(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    const idx = t.indexOf("=");
    if (idx <= 0) continue;
    out[t.slice(0, idx).trim()] = t.slice(idx + 1).trim();
  }
  return out;
}

function slug(s: string): string {
  return (s || "rule").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "rule";
}

export default function LogPipelineRules() {
  const { toast } = useToast();

  const { data: rules = [], isLoading, isError } = useQuery<PipelineRule[]>({
    queryKey: ["/api/log-pipeline-rules"],
  });

  // Rule-editor form state
  const [name, setName] = useState("");
  const [priority, setPriority] = useState("100");
  const [actionType, setActionType] = useState<ActionType>("drop");
  const [mSource, setMSource] = useState("");
  const [mCategory, setMCategory] = useState("");
  const [mLevel, setMLevel] = useState("");
  const [mMessageRegex, setMMessageRegex] = useState("");
  const [mFieldName, setMFieldName] = useState("");
  const [mFieldRegex, setMFieldRegex] = useState("");
  const [sampleRate, setSampleRate] = useState("0.1");
  const [redactSets, setRedactSets] = useState<string[]>(["secret", "email"]);
  const [redactCustom, setRedactCustom] = useState("");
  const [redactReplacement, setRedactReplacement] = useState("***");
  const [enrichTags, setEnrichTags] = useState("environment=prod");
  const [enrichFields, setEnrichFields] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ["/api/log-pipeline-rules"] });

  const createMutation = useMutation({
    mutationFn: (data: any) => apiJson<PipelineRule>("/api/log-pipeline-rules", "POST", data),
    onSuccess: () => {
      invalidate();
      toast({ title: "Pipeline rule added", description: "Agents pull it on their next check-in." });
    },
    onError: (error: any) => setFormError(error?.message || "Server rejected the rule"),
  });

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => apiJson(`/api/log-pipeline-rules/${id}`, "PATCH", { enabled }),
    onSuccess: () => invalidate(),
    onError: (error: any) => toast({ title: "Error", description: error?.message || "Failed to update rule", variant: "destructive" }),
  });

  const priorityMutation = useMutation({
    mutationFn: ({ id, priority }: { id: string; priority: number }) => apiJson(`/api/log-pipeline-rules/${id}`, "PATCH", { priority }),
    onSuccess: () => invalidate(),
    onError: (error: any) => toast({ title: "Error", description: error?.message || "Failed to reorder", variant: "destructive" }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/log-pipeline-rules/${id}`, "DELETE"),
    onSuccess: () => { invalidate(); toast({ title: "Pipeline rule deleted" }); },
    onError: (error: any) => toast({ title: "Error", description: error?.message || "Failed to delete rule", variant: "destructive" }),
  });

  const toggleSet = (s: string) =>
    setRedactSets((cur) => (cur.includes(s) ? cur.filter((x) => x !== s) : [...cur, s]));

  const buildDefinition = (): any => {
    const match: any = {};
    if (mSource.trim()) match.source = mSource.trim();
    if (mCategory.trim()) match.category = mCategory.trim();
    if (mLevel.trim()) match.level = mLevel.trim();
    if (mMessageRegex.trim()) match.messageRegex = mMessageRegex.trim();
    if (mFieldName.trim() && mFieldRegex.trim()) match.field = { name: mFieldName.trim(), regex: mFieldRegex.trim() };

    let action: any;
    if (actionType === "drop") action = { type: "drop" };
    else if (actionType === "sample") action = { type: "sample", rate: Number(sampleRate) };
    else if (actionType === "redact") {
      const patterns = [...redactSets, ...redactCustom.split("\n").map((s) => s.trim()).filter(Boolean)];
      action = { type: "redact", patterns, replacement: redactReplacement || "***" };
    } else {
      const tags = parseKv(enrichTags);
      const fields = parseKv(enrichFields);
      action = { type: "enrich" };
      if (Object.keys(tags).length) action.tags = tags;
      if (Object.keys(fields).length) action.fields = fields;
    }
    const def: any = { id: `${slug(name)}-${Date.now().toString(36)}`, enabled: true, action };
    if (Object.keys(match).length) def.match = match;
    return def;
  };

  const submit = () => {
    setFormError(null);
    if (!name.trim()) { setFormError("Name is required."); return; }
    const definition = buildDefinition();
    createMutation.mutate({
      name: name.trim(),
      priority: Number(priority) || 100,
      definition,
    }, { onSuccess: () => { setName(""); } });
  };

  const sorted = [...rules].sort((a, b) => (a.priority - b.priority) || a.id.localeCompare(b.id));
  const rejected = sorted.filter((r) => r.rejectedReason);

  // Reordering swaps priorities with the adjacent rule. A naive +/-1 does nothing when
  // priorities are spaced (100/200/300) and flips nothing when two rules tie.
  const moveRule = (index: number, dir: -1 | 1) => {
    const rule = sorted[index];
    const neighbor = sorted[index + dir];
    if (!rule || !neighbor) return;
    if (rule.priority === neighbor.priority) {
      priorityMutation.mutate({ id: rule.id, priority: rule.priority + dir });
      return;
    }
    priorityMutation.mutate({ id: rule.id, priority: neighbor.priority });
    priorityMutation.mutate({ id: neighbor.id, priority: rule.priority });
  };

  return (
    <RoleGuard minimum="content_developer" fallback="page">
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
        <SIEMNavigation title="Edge Log Pipeline" icon={Filter} />
        <div className="max-w-6xl mx-auto p-6 space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2"><Info className="h-4 w-4" /> How this works</CardTitle>
              <CardDescription>
                Endpoint agents apply these rules <strong>at the edge, inside enqueue(), BEFORE shipping</strong> collected
                and tailed events — so a noisy host stops flooding the SIEM (cost + bandwidth + storage). Agents must have
                <code> enableLogPipeline</code> on (default off = passthrough). Rules run in ascending priority:
                the first <code>drop</code> or sampled-out event short-circuits; <code>redact</code>/<code>enrich</code>
                mutate and continue. The agent's <strong>own</strong> operational/health events (agent-queue, self-protect,
                upgrade, live-query, active-response) <strong>always bypass</strong> — you never lose visibility into the fleet.
                Filtered/enriched events land in the normal log pipeline; the point is <strong>fewer and cleaner</strong> events.
                Fail-open: a bad rule can never drop an event. Every stored rule is re-validated when agents pull their config —
                an enabled one that no longer passes is <strong>not distributed</strong>, and is flagged below so it is not
                mistaken for a rule the fleet is running.
              </CardDescription>
            </CardHeader>
          </Card>

          {/* Rule editor */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2"><Plus className="h-4 w-4" /> Add pipeline rule</CardTitle>
              <CardDescription>Match (all fields optional — empty match = every event) then choose an action.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid md:grid-cols-3 gap-3">
                <div>
                  <Label htmlFor="pr-name">Name</Label>
                  <Input id="pr-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. drop nginx healthchecks" data-testid="input-pr-name" />
                </div>
                <div>
                  <Label htmlFor="pr-priority">Priority (lower runs first)</Label>
                  <Input id="pr-priority" type="number" value={priority} onChange={(e) => setPriority(e.target.value)} data-testid="input-pr-priority" />
                </div>
                <div>
                  <Label>Action</Label>
                  <Select value={actionType} onValueChange={(v) => setActionType(v as ActionType)}>
                    <SelectTrigger data-testid="select-pr-action"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="drop">drop (discard noise)</SelectItem>
                      <SelectItem value="sample">sample (keep a fraction)</SelectItem>
                      <SelectItem value="redact">redact (mask secrets/PII)</SelectItem>
                      <SelectItem value="enrich">enrich (add tags/fields)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="border-t pt-3">
                <p className="text-sm font-medium mb-2">Match</p>
                <div className="grid md:grid-cols-3 gap-3">
                  <div><Label htmlFor="m-source">source</Label><Input id="m-source" value={mSource} onChange={(e) => setMSource(e.target.value)} placeholder="e.g. nginx" data-testid="input-m-source" /></div>
                  <div><Label htmlFor="m-category">category</Label><Input id="m-category" value={mCategory} onChange={(e) => setMCategory(e.target.value)} placeholder="e.g. web" data-testid="input-m-category" /></div>
                  <div><Label htmlFor="m-level">level</Label><Input id="m-level" value={mLevel} onChange={(e) => setMLevel(e.target.value)} placeholder="e.g. debug" data-testid="input-m-level" /></div>
                  <div className="md:col-span-3"><Label htmlFor="m-msg">messageRegex</Label><Input id="m-msg" value={mMessageRegex} onChange={(e) => setMMessageRegex(e.target.value)} placeholder="e.g. GET /healthz" className="font-mono text-xs" data-testid="input-m-msg" /></div>
                  <div><Label htmlFor="m-field">field name</Label><Input id="m-field" value={mFieldName} onChange={(e) => setMFieldName(e.target.value)} placeholder="metadata key" data-testid="input-m-field" /></div>
                  <div className="md:col-span-2"><Label htmlFor="m-field-re">field regex</Label><Input id="m-field-re" value={mFieldRegex} onChange={(e) => setMFieldRegex(e.target.value)} placeholder="matches metadata[name]" className="font-mono text-xs" data-testid="input-m-field-re" /></div>
                </div>
              </div>

              {actionType === "sample" && (
                <div className="border-t pt-3">
                  <Label htmlFor="pr-rate">Keep rate (0–1, deterministic by message+source)</Label>
                  <Input id="pr-rate" type="number" step="0.05" min="0" max="1" value={sampleRate} onChange={(e) => setSampleRate(e.target.value)} className="max-w-xs" data-testid="input-pr-rate" />
                </div>
              )}

              {actionType === "redact" && (
                <div className="border-t pt-3 space-y-3">
                  <div>
                    <p className="text-sm font-medium mb-2">Built-in pattern sets</p>
                    <div className="flex flex-wrap gap-4">
                      {REDACTION_SETS.map((s) => (
                        <label key={s} className="flex items-center gap-2 text-sm">
                          <Checkbox checked={redactSets.includes(s)} onCheckedChange={() => toggleSet(s)} data-testid={`check-redact-${s}`} />
                          <span className="font-mono">{s}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                  <div><Label htmlFor="pr-custom">Custom regex patterns (one per line)</Label><Textarea id="pr-custom" value={redactCustom} onChange={(e) => setRedactCustom(e.target.value)} rows={3} className="font-mono text-xs" placeholder="\\bSSN-\\d{9}\\b" data-testid="textarea-redact-custom" /></div>
                  <div><Label htmlFor="pr-repl">Replacement</Label><Input id="pr-repl" value={redactReplacement} onChange={(e) => setRedactReplacement(e.target.value)} className="max-w-xs" data-testid="input-redact-repl" /></div>
                </div>
              )}

              {actionType === "enrich" && (
                <div className="border-t pt-3 grid md:grid-cols-2 gap-3">
                  <div><Label htmlFor="pr-tags">Tags (key=value per line → metadata.tags)</Label><Textarea id="pr-tags" value={enrichTags} onChange={(e) => setEnrichTags(e.target.value)} rows={4} className="font-mono text-xs" data-testid="textarea-enrich-tags" /></div>
                  <div><Label htmlFor="pr-fields">Fields (key=value per line → metadata)</Label><Textarea id="pr-fields" value={enrichFields} onChange={(e) => setEnrichFields(e.target.value)} rows={4} className="font-mono text-xs" placeholder="dc=us-east" data-testid="textarea-enrich-fields" /></div>
                </div>
              )}

              {formError && <p className="text-sm text-red-600 dark:text-red-400" data-testid="text-pr-error">{formError}</p>}
              <Button onClick={submit} disabled={createMutation.isPending} data-testid="button-add-pr">
                <Plus className="h-4 w-4 mr-1" /> Validate &amp; add rule
              </Button>
            </CardContent>
          </Card>

          {/* Rule list */}
          <Card>
            <CardHeader>
              <CardTitle>Pipeline rules ({rules.length})</CardTitle>
              <CardDescription>Applied top-to-bottom (ascending priority). Disable to stop distributing without deleting.</CardDescription>
              {rejected.length > 0 && (
                <div className="mt-3 flex items-start gap-2 rounded-md border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-300" data-testid="alert-pr-rejected">
                  <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
                  <span>
                    <strong>
                      {rejected.length} enabled rule{rejected.length === 1 ? " is" : "s are"} switched on here but running on no agent.
                    </strong>{" "}
                    The server re-validates every stored rule when agents pull their config and skips the ones it cannot run
                    safely, so these are doing nothing to the event stream. Fix the rule and re-save it. A skipped
                    <code> redact</code> rule means those events are being shipped unmasked.
                  </span>
                </div>
              )}
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <p className="text-sm text-muted-foreground">Loading…</p>
              ) : isError ? (
                <p className="text-sm text-red-600">Failed to load pipeline rules.</p>
              ) : sorted.length === 0 ? (
                <p className="text-sm text-muted-foreground">No pipeline rules yet. Add one above.</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Order</TableHead>
                      <TableHead>Name</TableHead>
                      <TableHead>Match</TableHead>
                      <TableHead>Action</TableHead>
                      <TableHead>Enabled</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {sorted.map((r, i) => (
                      <TableRow key={r.id} data-testid={`row-pr-${r.id}`} className={r.rejectedReason ? "bg-red-50/60 dark:bg-red-950/20" : undefined}>
                        <TableCell className="whitespace-nowrap">
                          <Badge variant="outline">{r.priority}</Badge>
                          <Button variant="ghost" size="icon" className="h-6 w-6" disabled={i === 0}
                            onClick={() => moveRule(i, -1)}
                            aria-label={`Move pipeline rule ${r.id} up`}
                            data-testid={`button-up-${r.id}`}><ArrowUp className="h-3 w-3" /></Button>
                          <Button variant="ghost" size="icon" className="h-6 w-6" disabled={i === sorted.length - 1}
                            onClick={() => moveRule(i, 1)}
                            aria-label={`Move pipeline rule ${r.id} down`}
                            data-testid={`button-down-${r.id}`}><ArrowDown className="h-3 w-3" /></Button>
                        </TableCell>
                        <TableCell className="font-medium">
                          <div className="flex items-center gap-2 flex-wrap">
                            {r.name}
                            {r.rejectedReason && (
                              <Badge variant="destructive" data-testid={`badge-pr-invalid-${r.id}`}>Invalid — not shipped</Badge>
                            )}
                          </div>
                          {r.rejectedReason && (
                            <p className="mt-1 font-normal text-xs text-red-600 dark:text-red-400 whitespace-normal" data-testid={`text-pr-reason-${r.id}`}>
                              {r.rejectedReason}
                            </p>
                          )}
                        </TableCell>
                        <TableCell className="font-mono text-xs max-w-xs truncate">{matchSummary(r.definition)}</TableCell>
                        <TableCell><Badge variant="secondary">{actionSummary(r.definition)}</Badge></TableCell>
                        <TableCell>
                          <Switch checked={r.enabled} onCheckedChange={(enabled) => toggleMutation.mutate({ id: r.id, enabled })} data-testid={`switch-pr-${r.id}`} />
                          {r.rejectedReason && (
                            <p className="mt-1 text-xs text-red-600 dark:text-red-400" data-testid={`text-pr-notshipped-${r.id}`}>on, not running</p>
                          )}
                        </TableCell>
                        <TableCell className="text-right">
                          <Button variant="ghost" size="sm" onClick={() => deleteMutation.mutate(r.id)} aria-label={`Delete pipeline rule ${r.id}`} data-testid={`button-delete-pr-${r.id}`}>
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
