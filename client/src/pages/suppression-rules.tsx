import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { AiDraftButton } from "@/components/AiDraftButton";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ComboboxInput } from "@/components/ui/combobox-input";
import {
  SUPPRESSION_FIELDS, SUPPRESSION_OPERATORS, valueSuggestionsFor,
  isSuppressionField, suppressionFieldHint,
} from "@/lib/ruleBuilderOptions";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import {
  Plus, Trash2, RefreshCw, Loader2, Filter, Shield, CheckCircle, Lightbulb, X,
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { RoleGuard, ContentDevOnly } from "@/components/RoleGuard";
import { formatDate, formatDateTime } from "@/lib/clock";
import { InheritedBadge, OptOutButton, PropagatedBadge, PropagationSwitches, usePropagationScope } from "@/components/tenants/PropagationControls";

interface SuppressionCondition {
  field: string;
  operator: string;
  value: string;
  /** Client-only stable identity for the editor rows; stripped before POST. */
  _key?: string;
}

interface SuppressionRule {
  id: string;
  name: string;
  description: string;
  conditions: SuppressionCondition[];
  suppressDurationMinutes: number;
  reason: string;
  hitCount: number;
  lastHitAt?: string;
  expiresAt?: string;
  isActive: boolean;
  createdBy?: string;
  createdAt: string;
  // Policy propagation (tenant hierarchy, phase 2b). A rule this tenant owns
  // can apply to the tenants below it and let them opt out; a row inherited
  // from above arrives read-only, marked with the owner's NAME.
  appliesToChildren?: boolean;
  childMayDisable?: boolean;
  inherited?: boolean;
  inheritedFrom?: string | null;
  readOnly?: boolean;
  optedOut?: boolean;
  inheritedBy?: number;
  optOutCount?: number;
}

/** 30 days: a suppression should lapse unless someone decides otherwise. 0 = permanent, chosen on purpose. */
const DEFAULT_SUPPRESSION_MINUTES = 30 * 24 * 60;
const EXPIRY_CHOICES: Array<{ key: string; label: string; days: number | null }> = [
  { key: "7", label: "Expire in 7 days", days: 7 },
  { key: "30", label: "Expire in 30 days", days: 30 },
  { key: "90", label: "Expire in 90 days", days: 90 },
  { key: "never", label: "Never expire", days: null },
];

/**
 * What a rule is doing NOW, from its own fields. The badge used to read
 * isActive alone, so an expired rule showed a green "Active" and "Expired"
 * could never appear.
 */
export function suppressionStatus(rule: { isActive: boolean; expiresAt?: string | null }, now = Date.now()):
  { kind: "disabled" | "expired" | "expiring" | "permanent"; label: string } {
  if (!rule.isActive) return { kind: "disabled", label: "Disabled" };
  if (rule.expiresAt) {
    const t = new Date(rule.expiresAt).getTime();
    if (!isNaN(t)) {
      if (t <= now) return { kind: "expired", label: "Expired" };
      const left = t - now;
      const label = left < 3_600_000 ? `Expires in ${Math.max(1, Math.round(left / 60_000))}m`
        : left < 86_400_000 ? `Expires in ${Math.round(left / 3_600_000)}h`
        : `Expires in ${Math.round(left / 86_400_000)}d`;
      return { kind: "expiring", label };
    }
  }
  return { kind: "permanent", label: "Active · permanent" };
}

const fmtWhen = (iso?: string | null) => formatDateTime(iso);

const OPERATORS = SUPPRESSION_OPERATORS;

let conditionKeySeq = 0;
// Editor rows are keyed by this, not by array index: with an index key, deleting
// condition #1 makes React reuse its DOM node for #2, so the operator dropdown and
// any focus/caret state slide onto the wrong row.
const nextConditionKey = () => `cond-${++conditionKeySeq}`;

const defaultCondition = (): SuppressionCondition => ({
  field: "",
  operator: "contains",
  value: "",
  _key: nextConditionKey(),
});

const defaultForm = () => ({
  name: "",
  description: "",
  suppressDurationMinutes: DEFAULT_SUPPRESSION_MINUTES,
  reason: "",
  conditions: [defaultCondition()],
  appliesToChildren: false,
  childMayDisable: false,
});

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function SuppressionRules({ embedded = false }: { embedded?: boolean } = {}) {
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [isSuggestOpen, setIsSuggestOpen] = useState(false);
  const [suggestions, setSuggestions] = useState<any[]>([]);
  const [formData, setFormData] = useState(defaultForm());
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data, isLoading, isError: suppressionError } = useQuery<{ rules: SuppressionRule[]; scope?: { descendants: number; inherited: number; inheritedVisible: boolean } }>({
    queryKey: ["/api/siem/suppression-rules"],
  });
  // The propagation switches are offered only where they can reach something.
  const { hasDescendants } = usePropagationScope();

  const rules: SuppressionRule[] = data?.rules ?? [];
  const activeRules = rules.filter((r) => { const k = suppressionStatus(r).kind; return k === "expiring" || k === "permanent"; }).length;
  const totalHits = rules.reduce((sum, r) => sum + (r.hitCount ?? 0), 0);

  const createMutation = useMutation({
    mutationFn: (body: typeof formData) =>
      apiJson("/api/siem/suppression-rules", "POST", body),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/suppression-rules"] });
      toast({ title: "Rule created", description: "Suppression rule has been created." });
      setIsCreateOpen(false);
      setFormData(defaultForm());
    },
    onError: (e: any) => {
      toast({ title: "Error", description: e?.message || "Failed to create rule.", variant: "destructive" });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/siem/suppression-rules/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/suppression-rules"] });
      toast({ title: "Rule deleted" });
    },
    onError: (e: any) => {
      toast({ title: "Error", description: e?.message || "Failed to delete rule.", variant: "destructive" });
    },
  });

  // Expiry and enable/disable without recreating the rule (PATCH /suppression-rules/:id).
  const patchMutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: { expiresAt?: string | null; isActive?: boolean; appliesToChildren?: boolean; childMayDisable?: boolean } }) =>
      apiJson(`/api/siem/suppression-rules/${id}`, "PATCH", body),
    onSuccess: (_d, vars) => {
      void queryClient.invalidateQueries({ queryKey: ["/api/siem/suppression-rules"] });
      toast({ title: vars.body.isActive === false ? "Rule disabled" : vars.body.isActive === true ? "Rule enabled"
        : vars.body.appliesToChildren !== undefined || vars.body.childMayDisable !== undefined ? "Child tenants updated" : "Expiry updated" });
    },
    onError: (e: any) => {
      toast({ title: "Error", description: e?.message || "Failed to update rule.", variant: "destructive" });
    },
  });
  // A child's opt-out of an inherited rule (where the owner allows it): the
  // engine stops applying that rule to THIS tenant at its next refresh.
  const optOutMutation = useMutation({
    mutationFn: async ({ id, optOut }: { id: string; optOut: boolean }) =>
      apiJson(`/api/siem/suppression-rules/${id}/opt-out`, optOut ? "POST" : "DELETE", optOut ? { reason: "opted out from the suppression rules page" } : undefined),
    onSuccess: (_d, vars) => {
      void queryClient.invalidateQueries({ queryKey: ["/api/siem/suppression-rules"] });
      toast({ title: vars.optOut ? "Opted out" : "Opted back in", description: vars.optOut ? "This inherited rule stops suppressing alerts in your tenant at the engine's next refresh (within a minute)." : "This inherited rule suppresses alerts in your tenant again at the engine's next refresh." });
    },
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Could not change the opt-out.", variant: "destructive" }),
  });
  const expiryFor = (key: string): string | null => {
    const c = EXPIRY_CHOICES.find((x) => x.key === key);
    return c?.days ? new Date(Date.now() + c.days * 86_400_000).toISOString() : null;
  };

  const suggestMutation = useMutation({
    mutationFn: () => apiJson<any>("/api/siem/suppression-rules/suggest", "POST"),
    onSuccess: (data: any) => {
      const suggestions = Array.isArray(data) ? data : data?.suggestions ?? [];
      setSuggestions(suggestions);
      setIsSuggestOpen(true);
    },
    onError: (e: any) => {
      toast({ title: "Error", description: e?.message || "Failed to fetch suggestions.", variant: "destructive" });
    },
  });

  function addCondition() {
    setFormData((prev) => ({ ...prev, conditions: [...prev.conditions, defaultCondition()] }));
  }

  function removeCondition(index: number) {
    setFormData((prev) => ({
      ...prev,
      conditions: prev.conditions.filter((_, i) => i !== index),
    }));
  }

  function updateCondition(index: number, field: keyof SuppressionCondition, value: string) {
    setFormData((prev) => {
      const conditions = [...prev.conditions];
      conditions[index] = { ...conditions[index], [field]: value };
      return { ...prev, conditions };
    });
  }

  function formatDuration(minutes: number) {
    if (minutes === 0) return "Permanent";
    if (minutes < 60) return `${minutes}m`;
    if (minutes < 1440) return `${Math.floor(minutes / 60)}h`;
    return `${Math.floor(minutes / 1440)}d`;
  }

  function applySuggestion(suggestion: any) {
    setFormData({
      name: suggestion.name ?? "",
      description: suggestion.description ?? "",
      suppressDurationMinutes: suggestion.suppressDurationMinutes ?? 0,
      reason: suggestion.reason ?? "",
      conditions: (suggestion.conditions ?? [defaultCondition()]).map(
        (c: SuppressionCondition) => ({ ...c, _key: c._key ?? nextConditionKey() }),
      ),
      appliesToChildren: false,
      childMayDisable: false,
    });
    setIsSuggestOpen(false);
    setIsCreateOpen(true);
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        {!embedded && <SIEMNavigation title="Suppression Rules" icon={Filter} />}

        <div className="container mx-auto py-6 px-4">
          {/* Header */}
          <div className="flex items-center justify-between mb-6">
            <div>
              <h2 className="text-2xl font-bold text-foreground">Suppression Rules</h2>
              <p className="text-sm text-gray-500 dark:text-gray-400">
                Manage false-positive suppression and noise reduction rules
              </p>
            </div>
            <div className="flex gap-2">
              <Button
                variant="outline"
                onClick={() => queryClient.invalidateQueries({ queryKey: ["/api/siem/suppression-rules"] })}
              >
                <RefreshCw className="h-4 w-4 mr-2" />
                Refresh
              </Button>
              <Button
                variant="outline"
                onClick={() => suggestMutation.mutate()}
                disabled={suggestMutation.isPending}
              >
                {suggestMutation.isPending
                  ? <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                  : <Lightbulb className="h-4 w-4 mr-2" />}
                Suggest Rules
              </Button>
              {/* Create/delete require content_developer server-side
                  (POST/DELETE /suppression-rules); analysts view + suggest only. */}
              <ContentDevOnly>
                <AiDraftButton kind="suppression_rule" what="suppression rule"
                  example="Hide port-scan alerts from our vulnerability scanner at 10.0.5.20 for the next 30 days"
                  onApply={(d) => {
                    const rows = (Array.isArray(d.conditions) ? d.conditions : []).map((c: SuppressionCondition) => ({ ...c, _key: nextConditionKey() }));
                    setFormData({ ...defaultForm(), ...d, conditions: rows.length ? rows : [defaultCondition()] });
                    setIsCreateOpen(true);
                  }} />
              </ContentDevOnly>
              <ContentDevOnly>
                <Button onClick={() => { setFormData(defaultForm()); setIsCreateOpen(true); }}>
                  <Plus className="h-4 w-4 mr-2" />
                  New Rule
                </Button>
              </ContentDevOnly>
            </div>
          </div>

          {/* Stats cards */}
          <div className="grid grid-cols-3 gap-4 mb-6">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-gray-500 dark:text-gray-400">Total Rules</p>
                    <p className="text-3xl font-bold text-blue-600">{rules.length}</p>
                  </div>
                  <Shield className="h-8 w-8 text-blue-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-gray-500 dark:text-gray-400">Active Rules</p>
                    <p className="text-3xl font-bold text-green-600">{activeRules}</p>
                  </div>
                  <CheckCircle className="h-8 w-8 text-green-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-gray-500 dark:text-gray-400">Total Hits</p>
                    <p className="text-3xl font-bold text-orange-600">{totalHits}</p>
                  </div>
                  <Filter className="h-8 w-8 text-orange-500" />
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Rules table */}
          <Card>
            <CardHeader>
              <CardTitle>Rules ({rules.length})</CardTitle>
            </CardHeader>
            <CardContent>
              {suppressionError ? (
                <div className="text-center py-8 text-red-500">
                  <p>Failed to load suppression rules. Please refresh the page.</p>
                </div>
              ) : isLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin text-gray-500 dark:text-gray-400" />
                </div>
              ) : rules.length === 0 ? (
                <div className="text-center py-12 text-gray-500 dark:text-gray-400">
                  <Filter className="h-12 w-12 mx-auto mb-4 text-gray-400" />
                  <p>No suppression rules found</p>
                  <ContentDevOnly>
                    <Button className="mt-4" onClick={() => { setFormData(defaultForm()); setIsCreateOpen(true); }}>
                      <Plus className="h-4 w-4 mr-2" />
                      Create First Rule
                    </Button>
                  </ContentDevOnly>
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Name</TableHead>
                      <TableHead>Conditions</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Expires</TableHead>
                      <TableHead>Hits</TableHead>
                      <TableHead>Last hit</TableHead>
                      <TableHead>Owner</TableHead>
                      <TableHead>Created</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((rule) => (
                      <TableRow key={rule.id}>
                        <TableCell>
                          <div>
                            <p className="font-medium">{rule.name}</p>
                            {rule.description && (
                              <p className="text-xs text-gray-500 dark:text-gray-400 truncate max-w-xs">{rule.description}</p>
                            )}
                            {(rule.inherited || rule.appliesToChildren) && (
                              <div className="mt-1 flex flex-wrap gap-1">
                                {rule.inherited
                                  ? <InheritedBadge id={rule.id} from={rule.inheritedFrom} optedOut={rule.optedOut} kind="suppression" />
                                  : <PropagatedBadge id={rule.id} reaches={rule.inheritedBy} optOutCount={rule.optOutCount} childMayDisable={rule.childMayDisable} />}
                              </div>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline">{rule.conditions?.length ?? 0} condition(s)</Badge>
                        </TableCell>
                        <TableCell data-testid={`suppression-status-${rule.id}`}>
                          {(() => {
                            const st = suppressionStatus(rule);
                            return st.kind === "expired" ? <Badge variant="outline" className="text-amber-600 border-amber-500/50">{st.label}</Badge>
                              : st.kind === "disabled" ? <Badge variant="secondary">{st.label}</Badge>
                              : <Badge className="bg-green-500 text-zinc-50">{st.label}</Badge>;
                          })()}
                        </TableCell>
                        <TableCell className="text-sm" data-testid={`suppression-expires-${rule.id}`} title={rule.expiresAt ? undefined : `Created with a ${formatDuration(rule.suppressDurationMinutes)} duration`}>
                          {rule.expiresAt ? fmtWhen(rule.expiresAt) : "never"}
                        </TableCell>
                        <TableCell>
                          {/* An inherited rule's hits are counted on the owner's row, for the whole estate: not this tenant's number. */}
                          <span className="font-mono">{rule.inherited ? "—" : rule.hitCount ?? 0}</span>
                        </TableCell>
                        <TableCell className="text-sm text-gray-500 dark:text-gray-400" data-testid={`suppression-last-hit-${rule.id}`}>
                          {fmtWhen(rule.lastHitAt)}
                        </TableCell>
                        <TableCell className="text-sm text-gray-500 dark:text-gray-400 font-mono truncate max-w-[10rem]" data-testid={`suppression-owner-${rule.id}`} title={rule.createdBy}>
                          {rule.createdBy || "—"}
                        </TableCell>
                        <TableCell className="text-sm text-gray-500 dark:text-gray-400">
                          {formatDate(rule.createdAt)}
                        </TableCell>
                        <TableCell className="text-right">
                          {rule.inherited ? (
                            // Read-only here: the parent edits it, once, for every tenant it reaches.
                            <div className="inline-flex items-center gap-2" data-testid={`row-readonly-${rule.id}`}>
                              <span className="text-xs text-muted-foreground">Read-only</span>
                              {rule.childMayDisable && (
                                <ContentDevOnly>
                                  <OptOutButton id={rule.id} optedOut={rule.optedOut === true} pending={optOutMutation.isPending} onToggle={(optOut) => optOutMutation.mutate({ id: rule.id, optOut })} />
                                </ContentDevOnly>
                              )}
                            </div>
                          ) : (
                          <ContentDevOnly>
                            <div className="inline-flex items-center gap-1">
                            {/* The owner's two propagation switches, inline (the rule has no edit dialog): offered only where the workspace has tenants below it. */}
                            {hasDescendants && (
                              <div className="mr-2 inline-flex flex-col items-end gap-1 text-xs" data-testid={`row-propagation-${rule.id}`}>
                                <label className="inline-flex items-center gap-1.5 cursor-pointer" title="In force for every tenant below this one whose links have policy propagation on — from this one rule">
                                  <Switch checked={rule.appliesToChildren === true} data-testid={`switch-applies-to-children-${rule.id}`}
                                    onCheckedChange={(v) => patchMutation.mutate({ id: rule.id, body: { appliesToChildren: v, ...(v ? {} : { childMayDisable: false }) } })} />
                                  <span>Applies to child tenants</span>
                                </label>
                                <label className="inline-flex items-center gap-1.5 cursor-pointer" title="Lets a child tenant opt out of this rule for itself">
                                  <Switch checked={rule.childMayDisable === true} disabled={rule.appliesToChildren !== true} data-testid={`switch-child-may-disable-${rule.id}`}
                                    onCheckedChange={(v) => patchMutation.mutate({ id: rule.id, body: { childMayDisable: v } })} />
                                  <span>Children may disable it</span>
                                </label>
                              </div>
                            )}
                            <Select onValueChange={(k) => patchMutation.mutate({ id: rule.id, body: { expiresAt: expiryFor(k) } })}>
                              <SelectTrigger className="h-8 w-36 text-xs" data-testid={`select-suppression-expiry-${rule.id}`} aria-label="Change expiry">
                                <SelectValue placeholder="Set expiry…" />
                              </SelectTrigger>
                              <SelectContent>
                                {EXPIRY_CHOICES.map((c) => <SelectItem key={c.key} value={c.key}>{c.label}</SelectItem>)}
                              </SelectContent>
                            </Select>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => patchMutation.mutate({ id: rule.id, body: { isActive: !rule.isActive } })}
                              disabled={patchMutation.isPending && patchMutation.variables?.id === rule.id}
                              data-testid={`btn-suppression-toggle-${rule.id}`}
                              title={rule.isActive ? "Disable this rule (keeps it and its hit history)" : "Enable this rule"}
                            >
                              {rule.isActive ? "Disable" : "Enable"}
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="text-red-500 hover:text-red-700"
                              onClick={() => {
                                if (confirm(`Delete rule "${rule.name}"?`)) {
                                  deleteMutation.mutate(rule.id);
                                }
                              }}
                              aria-label="Delete suppression rule"
                              title="Delete rule"
                            >
                              <Trash2 className="h-4 w-4" />
                            </Button>
                            </div>
                          </ContentDevOnly>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Create Rule Dialog */}
        <Dialog open={isCreateOpen} onOpenChange={(open) => { setIsCreateOpen(open); }}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle>New Suppression Rule</DialogTitle>
            </DialogHeader>
            <div className="space-y-4 max-h-[70vh] overflow-y-auto pr-1">
              <div className="space-y-1">
                <Label>Name *</Label>
                <Input
                  value={formData.name}
                  onChange={(e) => setFormData((p) => ({ ...p, name: e.target.value }))}
                  placeholder="e.g. Suppress scanner noise from 192.168.1.0/24"
                />
              </div>

              <div className="space-y-1">
                <Label>Description</Label>
                <Input
                  value={formData.description}
                  onChange={(e) => setFormData((p) => ({ ...p, description: e.target.value }))}
                  placeholder="What does this rule suppress and why?"
                />
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-1">
                  <Label>Duration (minutes; 30 days by default, 0 = permanent)</Label>
                  <NumberInput
                    min={0}
                    value={formData.suppressDurationMinutes}
                    onValueChange={(v) =>
                      setFormData((p) => ({ ...p, suppressDurationMinutes: v }))
                    }
                    fallback={0}
                  />
                </div>
                <div className="space-y-1">
                  <Label>Reason</Label>
                  <Input
                    value={formData.reason}
                    onChange={(e) => setFormData((p) => ({ ...p, reason: e.target.value }))}
                    placeholder="e.g. Known false positive from scanner"
                  />
                </div>
              </div>

              {/* Conditions builder */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <Label>Conditions</Label>
                  <Button type="button" variant="outline" size="sm" onClick={addCondition}>
                    <Plus className="h-3 w-3 mr-1" />
                    Add Condition
                  </Button>
                </div>
                {formData.conditions.map((cond, idx) => {
                  const opMeta = OPERATORS.find((o) => o.value === cond.operator);
                  // The suppression engine matches a CLOSED field set and rejects
                  // anything else, so this control offers exactly that set rather
                  // than accepting free text and failing at submit (B53-UI-001).
                  // An unrecognised field can still ARRIVE here — from an older
                  // rule, the API, or a suggestion — so it is shown and flagged
                  // rather than silently blanked into someone else's rule.
                  const fieldHint = suppressionFieldHint(cond.field);
                  const fieldBad = !!cond.field && !isSuppressionField(cond.field);
                  return (
                  <div key={cond._key ?? idx} className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Select
                      value={cond.field}
                      onValueChange={(v) => updateCondition(idx, "field", v)}
                    >
                      <SelectTrigger
                        className={`flex-1${fieldBad ? " border-red-500 text-red-600 dark:text-red-400" : ""}`}
                        aria-invalid={fieldBad || undefined}
                        data-testid={`suppression-field-${idx}`}
                      >
                        <SelectValue placeholder="Field (e.g. sourceIp)" />
                      </SelectTrigger>
                      <SelectContent>
                        {SUPPRESSION_FIELDS.map((f) => (
                          <SelectItem key={f.value} value={f.value}>
                            {f.description ? `${f.label} — ${f.description}` : f.label}
                          </SelectItem>
                        ))}
                        {fieldBad && (
                          <SelectItem value={cond.field} disabled>
                            {cond.field} — not a suppression field
                          </SelectItem>
                        )}
                      </SelectContent>
                    </Select>
                    <Select
                      value={cond.operator}
                      onValueChange={(v) => updateCondition(idx, "operator", v)}
                    >
                      <SelectTrigger className="w-40">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {OPERATORS.map((op) => (
                          <SelectItem key={op.value} value={op.value}>{op.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    {opMeta?.noValue ? (
                      <div className="flex-1 text-xs text-muted-foreground italic px-2">no value needed</div>
                    ) : (
                      <ComboboxInput
                        placeholder={opMeta?.list ? "value1, value2, …" : "Value"}
                        value={cond.value}
                        onValueChange={(v) => updateCondition(idx, "value", v)}
                        options={valueSuggestionsFor(cond.field).map((v) => ({ value: v }))}
                        className="flex-1"
                      />
                    )}
                    {formData.conditions.length > 1 && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="text-red-500 hover:text-red-700 shrink-0"
                        aria-label="Remove condition"
                        onClick={() => removeCondition(idx)}
                      >
                        <X className="h-4 w-4" />
                      </Button>
                    )}
                  </div>
                  {fieldHint && (
                    <p
                      className="text-xs text-red-600 dark:text-red-400 px-1"
                      data-testid={`suppression-field-error-${idx}`}
                    >
                      {fieldHint}
                    </p>
                  )}
                  </div>
                  );
                })}
              </div>

              {hasDescendants && (
                <PropagationSwitches kind="suppression" value={{ appliesToChildren: formData.appliesToChildren, childMayDisable: formData.childMayDisable }}
                  onChange={(next) => setFormData((p) => ({ ...p, ...next }))} />
              )}

              <DialogFooter>
                <Button
                  onClick={() => createMutation.mutate({
                    ...formData,
                    conditions: formData.conditions.map(({ _key, ...rest }) => rest),
                  })}
                  disabled={
                    createMutation.isPending ||
                    !formData.name ||
                    // Every condition must name a field the engine accepts. The
                    // server still rejects the rest fail-closed; this just means
                    // the operator learns while editing instead of on submit.
                    formData.conditions.some((c) => !isSuppressionField(c.field))
                  }
                >
                  {createMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                  Create Rule
                </Button>
              </DialogFooter>
            </div>
          </DialogContent>
        </Dialog>

        {/* Suggestions Dialog */}
        <Dialog open={isSuggestOpen} onOpenChange={setIsSuggestOpen}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Lightbulb className="h-5 w-5 text-yellow-500" />
                Suggested Suppression Rules
              </DialogTitle>
            </DialogHeader>
            <div className="space-y-3 max-h-[60vh] overflow-y-auto">
              {suggestions.length === 0 ? (
                <p className="text-sm text-gray-500 dark:text-gray-400 text-center py-4">
                  No suggestions available. More false-positive history is needed.
                </p>
              ) : (
                suggestions.map((s, i) => (
                  <div key={s.name ?? `suggestion-${i}`} className="border rounded-lg p-4 space-y-2">
                    <div className="flex items-start justify-between gap-4">
                      <div>
                        <p className="font-medium">{s.name ?? "Unnamed suggestion"}</p>
                        {s.description && (
                          <p className="text-sm text-gray-500 dark:text-gray-400">{s.description}</p>
                        )}
                        {s.reason && (
                          <p className="text-xs text-gray-400 mt-1">Reason: {s.reason}</p>
                        )}
                      </div>
                      <Button size="sm" onClick={() => applySuggestion(s)}>
                        Use This
                      </Button>
                    </div>
                    {s.conditions && s.conditions.length > 0 && (
                      <div className="flex flex-wrap gap-1 mt-2">
                        {s.conditions.map((c: any, ci: number) => (
                          <Badge key={ci} variant="outline" className="text-xs font-mono">
                            {c.field} {c.operator} "{c.value}"
                          </Badge>
                        ))}
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          </DialogContent>
        </Dialog>
      </div>
    </RoleGuard>
  );
}
