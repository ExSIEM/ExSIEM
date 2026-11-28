import { useState, useEffect, useMemo } from "react";
import { useSearch, Link } from "wouter";
import { ContentPackDialog } from "@/components/ContentPackDialog";
import { Share2 } from "lucide-react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ComboboxInput } from "@/components/ui/combobox-input";
import {
  CORRELATION_FIELDS, CORRELATION_OPERATORS, valueSuggestionsFor,
} from "@/lib/ruleBuilderOptions";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { apiJson, apiDownload } from "@/lib/queryClient";
import {
  Plus,
  Search,
  GitBranch,
  Target,
  Trash2,
  Edit,
  RefreshCw,
  Loader2,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Sparkles,
  Brain,
  Code,
  FlaskConical,
  History,
  Clock,
  RotateCcw,
  FileDown,
  BellOff,
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { RuleTesterDialog, type TestableRule } from "@/components/RuleTesterDialog";
import { RuleSampleStarter } from "@/components/RuleSampleStarter";
import { RULE_DRAFT_STORAGE_KEY, type RuleDraft } from "@shared/ruleDraft";
import { RoleGuard } from "@/components/RoleGuard";
import { formatDateTime, formatNumber, parseDate } from "@/lib/clock";

interface CorrelationRule {
  id: string;
  name: string;
  description: string;
  ruleLogic: any;
  conditions?: any[];
  // The window the engine runs, in minutes (the column); ruleLogic.timeWindow mirrors it since 2026-10-12.
  timeWindowMinutes?: number;
  severity: string;
  category: string;
  mitreAttackIds: string[];
  isEnabled: boolean;
  matchCount: number;
  lastTriggered?: string;
  tenantId: string;
  createdBy?: string;
  createdAt: string;
  updatedAt?: string;
  // Joined server-side by GET /api/siem/correlation-rules (server/correlationRuleList.ts):
  // the verdicts on the alerts this rule produced, on every row, however many rules there are.
  fired: number;
  openAlerts: number;
  last7d: number;
  lastFired: string | null;
  falsePositives: number;
  truePositives: number;
  untriaged: number;
  /** TP / (TP + FP), 0..1, or null with no verdict yet. */
  precision: number | null;
  // Policy propagation (tenant hierarchy, phase 2). A rule this tenant owns
  // can apply to the tenants below it (appliesToChildren) and let them opt out
  // (childMayDisable); a row inherited from above arrives read-only, marked
  // with the owner's NAME — the only thing about the parent a child ever sees.
  appliesToChildren?: boolean;
  childMayDisable?: boolean;
  inherited?: boolean;
  inheritedFrom?: string | null;
  readOnly?: boolean;
  optedOut?: boolean;
  optedOutAt?: string | null;
  /** The owner's view: tenants the rule reaches, and how many opted out. */
  inheritedBy?: number;
  optOutCount?: number;
}

/** What GET /api/siem/correlation-rules says about this workspace's place in the hierarchy. */
interface RuleListScope {
  descendants: number;
  inherited: number;
  inheritedVisible: boolean;
}

const RULE_SORTS = [
  { value: "created", label: "Newest first" },
  { value: "fired", label: "Most fired" },
  { value: "lastFired", label: "Last fired" },
  { value: "falsePositives", label: "Most false positives" },
  { value: "precision", label: "Lowest precision" },
  { value: "name", label: "Name" },
] as const;

/** One row of GET /api/siem/correlation-rules/efficacy. */
interface RuleEfficacy {
  ruleId: string;
  ruleName: string;
  isEnabled: boolean;
  severity: string | null;
  fired: number;
  last7d: number;
  lastFired: string | null;
  falsePositives: number;
  truePositives: number;
  untriaged: number;
  /** TP / (TP + FP), 0..1, or null with no verdict yet. */
  precision: number | null;
}

const pct = (p: number | null | undefined) => (p == null ? "—" : `${Math.round(p * 100)}%`);

const severityColors: Record<string, string> = {
  critical: "bg-red-500 text-zinc-50",
  high: "bg-orange-500 text-zinc-50",
  medium: "bg-yellow-500 text-black",
  low: "bg-blue-500 text-zinc-50",
  informational: "bg-muted text-foreground"
};

// Human-readable operator labels for the at-a-glance logic summary on each rule
// card. Covers every operator the engine compiles (server/realtimePipeline.ts).
const OPERATOR_LABEL: Record<string, string> = {
  contains: "contains", not_contains: "does not contain",
  contains_any: "contains any of", not_contains_any: "contains none of",
  "=": "=", equals: "=", "!=": "≠", not_equals: "≠",
  regex: "matches", not_regex: "does not match",
  starts_with: "starts with", ends_with: "ends with",
  gt: ">", ">": ">", lt: "<", "<": "<", gte: "≥", ">=": "≥", lte: "≤", "<=": "≤",
  in: "in", not_in: "not in",
  in_referenceset: "in reference set", not_in_referenceset: "not in reference set",
  exists: "is present", not_exists: "is absent",
};

// Render a created rule's actual match logic as one compact line so it's readable
// without opening the editor. Mirrors how the edit path reads the rule
// (rule.conditions ?? ruleLogic.conditions; the window is the engine's column, in minutes).
function summarizeRuleLogic(rule: CorrelationRule): string {
  const rl = rule.ruleLogic || {};
  const conditions: any[] = (rule.conditions?.length ? rule.conditions : rl.conditions) || [];
  const parts = conditions
    .filter((c: any) => c && c.field)
    .map((c: any) => {
      const op = OPERATOR_LABEL[c.operator] ?? c.operator ?? "=";
      if (c.operator === "exists" || c.operator === "not_exists") return `${c.field} ${op}`;
      const val = c.value === undefined || c.value === null || c.value === "" ? "…" : `"${c.value}"`;
      return `${c.field} ${op} ${val}`;
    });
  const logic = parts.length ? parts.join(" AND ") : "no conditions set";
  const meta: string[] = [];
  const threshold = Number(rl.threshold);
  const win = Number(rule.timeWindowMinutes ?? rl.timeWindow);
  if (Number.isFinite(threshold) && threshold > 1) {
    meta.push(`≥ ${threshold} events`);
    if (Number.isFinite(win) && win > 0) meta.push(`in ${win}m`);
  } else if (Number.isFinite(win) && win > 0) {
    meta.push(`within ${win}m`);
  }
  if (rl.groupBy) meta.push(`per ${rl.groupBy}`);
  if (rl.uniqueField) meta.push(`across distinct ${rl.uniqueField}`);
  return meta.length ? `${logic}  ·  ${meta.join(", ")}` : logic;
}

// Editor rows need stable identity. With an index key, deleting condition #1 makes
// React reuse its DOM node for #2, dragging focus/caret and the operator dropdown
// onto the wrong row. `_key` is client-only and is stripped before every write.
let correlationConditionKeySeq = 0;
const nextConditionKey = () => `cc-${++correlationConditionKeySeq}`;
const newCondition = () => ({ field: "message", operator: "contains", value: "", _key: nextConditionKey() });
const withConditionKeys = (conds: any[]): any[] =>
  (conds ?? []).map((c: any) => ({ ...c, _key: c?._key ?? nextConditionKey() }));
const stripConditionKeys = (conds: any[]): any[] =>
  (conds ?? []).map(({ _key, ...rest }: any) => rest);

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function CorrelationRules({ embedded = false }: { embedded?: boolean } = {}) {
  const [searchQuery, setSearchQuery] = useState("");
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [isAIGenerateOpen, setIsAIGenerateOpen] = useState(false);
  const [aiPrompt, setAiPrompt] = useState("");
  const [aiGeneratedRule, setAiGeneratedRule] = useState<any>(null);
  /** The save route's verdict on the generated draft (issues block, warnings advise). */
  const [aiValidation, setAiValidation] = useState<{ ok: boolean; issues: string[]; warnings: string[] } | null>(null);
  const [aiExplanation, setAiExplanation] = useState("");
  const [selectedRule, setSelectedRule] = useState<CorrelationRule | null>(null);
  // A rule saved before the Custom Logic tab was removed may still carry an
  // expression no engine evaluates; the editor says so and clears it on save.
  const [legacyExpression, setLegacyExpression] = useState("");
  // A saved rule row, or the editor's unsaved body (see formRuleBody below).
  const [testRule, setTestRule] = useState<TestableRule | null>(null);
  const [historyRule, setHistoryRule] = useState<CorrelationRule | null>(null);
  const [formData, setFormData] = useState({
    name: "",
    description: "",
    severity: "medium",
    category: "threat_detection",
    mitreAttackIds: "",
    ruleLogic: {
      conditions: [newCondition()],
      timeWindow: 5,
      threshold: 1,
      groupBy: null as string | null,
      uniqueField: null as string | null,
      customExpression: ""
    },
    isEnabled: true,
    appliesToChildren: false,
    childMayDisable: false,
  });
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [packOpen, setPackOpen] = useState(false);

  // wouter's useLocation() returns the PATHNAME only (never the query
  // string) — location.split("?")[1] was always undefined, so a deep link
  // from MITRE Coverage's "Add Detection Rule" button silently landed on a
  // plain, empty create form. useSearch() is the hook that actually reads
  // location.search; every other page in this app that parses a query
  // param (offenses.tsx, cases.tsx, log-search.tsx) already uses it.
  const searchString = useSearch();
  const initialMitre = new URLSearchParams(searchString).get("mitre") ?? "";
  // ?rule=<id> — the round trip from an alert: open that rule's editor and
  // highlight its row if it is on the page.
  const initialRuleId = new URLSearchParams(searchString).get("rule") ?? "";
  const [highlightedRuleId, setHighlightedRuleId] = useState<string>("");

  useEffect(() => {
    if (initialMitre) {
      setFormData(prev => ({ ...prev, mitreAttackIds: initialMitre }));
      setIsCreateOpen(true);
    }
  }, [initialMitre]);

  // ?sample=1 — "Create a rule from this event" in Log Search: the raw line was
  // left in sessionStorage (it can be longer than a URL should carry). Open the
  // editor with it already in the sample box.
  // ?new=1 — "Create a live rule" on the Detection Rules page: open the editor.
  // ?draft=1 — "Use in rule builder" there: a draft (shared/ruleDraft.ts) was
  // left in sessionStorage; open the editor holding it, to be tested and saved
  // into the store the pipeline compiles.
  const [draftNotes, setDraftNotes] = useState<string[]>([]);
  useEffect(() => {
    const q = new URLSearchParams(searchString);
    if (q.get("new") === "1") { setIsCreateOpen(true); return; }
    if (q.get("draft") !== "1") return;
    let draft: RuleDraft | null = null;
    try {
      const raw = sessionStorage.getItem(RULE_DRAFT_STORAGE_KEY);
      sessionStorage.removeItem(RULE_DRAFT_STORAGE_KEY);
      draft = raw ? JSON.parse(raw) as RuleDraft : null;
    } catch { draft = null; }
    if (draft && typeof draft === "object") {
      const conds = Array.isArray(draft.conditions) && draft.conditions.length ? draft.conditions : [];
      setFormData((prev) => ({
        ...prev,
        name: String(draft!.name ?? ""),
        description: String(draft!.description ?? ""),
        severity: ["critical", "high", "medium", "low"].includes(String(draft!.severity)) ? String(draft!.severity) : "medium",
        mitreAttackIds: String(draft!.mitreAttackIds ?? ""),
        ruleLogic: {
          ...prev.ruleLogic,
          conditions: conds.length ? withConditionKeys(conds) : [newCondition()],
          timeWindow: Number(draft!.timeWindow) > 0 ? Number(draft!.timeWindow) : 5,
          threshold: Number(draft!.threshold) >= 1 ? Number(draft!.threshold) : 1,
        },
      }));
      setDraftNotes(Array.isArray(draft.notes) ? draft.notes.map(String) : []);
    }
    setIsCreateOpen(true);
  }, [searchString]);

  const [sampleLine, setSampleLine] = useState("");
  useEffect(() => {
    if (new URLSearchParams(searchString).get("sample") !== "1") return;
    let line = "";
    try { line = sessionStorage.getItem("exsiem.ruleSample") ?? ""; sessionStorage.removeItem("exsiem.ruleSample"); } catch { /* no storage */ }
    if (line) setSampleLine(line);
    setIsCreateOpen(true);
  }, [searchString]);

  // Server-side pagination + search. Previously this fetched the bare endpoint,
  // which defaults to 50 rows — so installs with thousands of rules only ever
  // showed the first 50. We now page through the full set and search server-side.
  const PAGE_SIZE = 100;
  const [page, setPage] = useState(0);
  const [debouncedSearch, setDebouncedSearch] = useState("");
  // Sort and filters are applied by the server (the list is paginated there),
  // so ranking by fired / precision covers every rule, not the page in hand.
  const [sortBy, setSortBy] = useState<(typeof RULE_SORTS)[number]["value"]>("created");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [enabledFilter, setEnabledFilter] = useState<"all" | "true" | "false">("all");
  const [mitreFilter, setMitreFilter] = useState("");
  useEffect(() => {
    const t = setTimeout(() => { setDebouncedSearch(searchQuery.trim()); setPage(0); }, 300);
    return () => clearTimeout(t);
  }, [searchQuery]);
  useEffect(() => { setPage(0); }, [sortBy, severityFilter, enabledFilter, mitreFilter]);

  const { data: rulesResp, isLoading, isError: rulesError } = useQuery<{ rules: CorrelationRule[]; total: number; scope?: RuleListScope }>({
    queryKey: ['/api/siem/correlation-rules', page, debouncedSearch, sortBy, severityFilter, enabledFilter, mitreFilter],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(page * PAGE_SIZE), sort: sortBy });
      if (debouncedSearch) qs.set('search', debouncedSearch);
      if (severityFilter !== "all") qs.set('severity', severityFilter);
      if (enabledFilter !== "all") qs.set('enabled', enabledFilter);
      if (mitreFilter.trim()) qs.set('mitre', mitreFilter.trim());
      return apiJson(`/api/siem/correlation-rules?${qs.toString()}`);
    },
    placeholderData: (prev) => prev, // keep the current page visible while the next loads
  });

  // The rule a deep link names, fetched on its own so it opens even when it is
  // not on the current page.
  const { data: linkedRule } = useQuery<CorrelationRule>({
    queryKey: ['/api/siem/correlation-rules', 'linked', initialRuleId],
    queryFn: () => apiJson(`/api/siem/correlation-rules/${initialRuleId}`),
    enabled: !!initialRuleId,
  });
  const rules: CorrelationRule[] = rulesResp?.rules ?? [];
  const totalRules = rulesResp?.total ?? 0;
  // The propagation switches are offered only where they can reach something.
  const hasDescendants = (rulesResp?.scope?.descendants ?? 0) > 0;
  const pageCount = Math.max(1, Math.ceil(totalRules / PAGE_SIZE));

  const { data: rulesStats } = useQuery<{ total: number; active: number; mitreTechniques: number; inherited?: number; propagated?: number }>({
    queryKey: ['/api/siem/correlation-rules/stats'],
  });

  // Per-rule verdicts from the alerts a rule produced AND the offenses they
  // were stitched into, ranked noisiest first — the feedback loop from the
  // analyst's "false positive" back to the rule that fired. Verdicts are given
  // on other pages, so this is refetched on every visit rather than cached.
  const { data: efficacyResp } = useQuery<{ rules: RuleEfficacy[]; computedAt: string }>({
    queryKey: ['/api/siem/correlation-rules/efficacy'],
    staleTime: 0,
  });
  const noisiest = useMemo(
    () => (efficacyResp?.rules ?? []).filter((r) => r.falsePositives > 0).slice(0, 5),
    [efficacyResp],
  );

  // Version history for the rule whose History dialog is open. Every change to
  // a rule's detection shape is an immutable snapshot + diff on the server; the
  // dialog lists them newest first and lets a content developer restore one.
  const { data: historyData, isLoading: historyLoading } = useQuery<{
    versions: Array<{ version: number; action: string; changedFields: string[]; actorType: string; actorLabel: string | null; note: string | null; createdAt: string }>;
    total: number;
  }>({
    queryKey: ['/api/siem/correlation-rules', historyRule?.id, 'versions'],
    queryFn: () => apiJson(`/api/siem/correlation-rules/${historyRule!.id}/versions?limit=100`),
    enabled: !!historyRule,
  });

  const restoreMutation = useMutation({
    mutationFn: async ({ id, version }: { id: string; version: number }) =>
      apiJson(`/api/siem/correlation-rules/${id}/versions/${version}/restore`, 'POST', {}),
    onSuccess: (_data, vars) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules'] });
      queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules/stats'] });
      toast({ title: "Rule restored", description: `Restored to version ${vars.version}. The engine picks it up on its next rules refresh.` });
    },
    onError: (err: any) => {
      toast({ title: "Restore refused", description: err?.message || "Failed to restore this version.", variant: "destructive" });
    }
  });

  // The tenant's reference sets, for the in_referenceset / not_in_referenceset
  // value picker. The operator names a set by its exact name, so a free-text
  // box invited a typo that compiled to a rule testing a set that does not
  // exist — which matches nothing (in) or everything (not in) with no error.
  const { data: referenceSets = [] } = useQuery<Array<{ id: string; name: string; entryCount?: number }>>({
    queryKey: ['/api/reference-sets'],
    queryFn: () => apiJson('/api/reference-sets'),
    staleTime: 60_000,
  });

  const createMutation = useMutation({
    mutationFn: async (data: any) => {
      const mitreIds = data.mitreAttackIds.split(',').map((s: string) => s.trim()).filter(Boolean);
      const conditions = stripConditionKeys(data.ruleLogic?.conditions ?? []);
      return apiJson('/api/siem/correlation-rules', 'POST', {
        ...data,
        mitreAttackIds: mitreIds,
        // Send the window where the SERVER reads it, not only nested in ruleLogic.
        // The server schema defaults a missing TOP-LEVEL `timeWindow` to 300, and
        // the live correlation compiler reads `time_window_minutes` — so a rule
        // authored here with "Time Window (minutes) = 1" persisted as
        // rule_logic.timeWindow 1 AND time_window_minutes 300, and ran with a
        // five-hour window. The page kept displaying 1 forever, so a detection
        // author reviewing their own rule had no way to see that its alerting,
        // suppression and threshold behaviour were nothing like what they
        // configured.
        timeWindow: data.ruleLogic?.timeWindow,
        // ruleLogic is persisted verbatim as JSON, so the editor-only _key has to be
        // stripped from both copies of the conditions, not just the top-level one.
        ruleLogic: { ...data.ruleLogic, conditions },
        // Send conditions at top level so backend stores them correctly
        conditions,
      });
    },
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules'] });
      queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules/stats'] });
      toast({ title: "Rule created", description: "Correlation rule has been created." });
      // The server saves a well-formed MITRE id it does not know, and says so.
      if (Array.isArray(data?.warnings) && data.warnings.length) toast({ title: "Saved with a warning", description: data.warnings.join(" "), variant: "destructive" });
      setIsCreateOpen(false);
      resetForm();
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to create rule.", variant: "destructive" });
    }
  });

  const updateMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: any }) => {
      const conditions = stripConditionKeys(data.ruleLogic?.conditions ?? []);
      return apiJson(`/api/siem/correlation-rules/${id}`, 'PATCH', {
        ...data,
        mitreAttackIds: typeof data.mitreAttackIds === 'string'
          ? data.mitreAttackIds.split(',').map((s: string) => s.trim()).filter(Boolean)
          : data.mitreAttackIds,
        // Same on edit: re-saving a rule must not silently re-acquire the 300
        // default either.
        timeWindow: data.ruleLogic?.timeWindow,
        ruleLogic: { ...data.ruleLogic, conditions },
        conditions,
      });
    },
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules'] });
      queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules/stats'] });
      toast({ title: "Rule updated", description: "Correlation rule has been updated." });
      if (Array.isArray(data?.warnings) && data.warnings.length) toast({ title: "Saved with a warning", description: data.warnings.join(" "), variant: "destructive" });
      setSelectedRule(null);
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to update rule.", variant: "destructive" });
    }
  });

  // Rule-level snooze: POST /correlation-rules/:id/suppress stores
  // suppressedUntil / suppressReason in ruleLogic and the engine skips the
  // rule until then, counting what it swallowed (ruleLogic.suppressedHits).
  // The route existed with no caller; this is it.
  const [snoozeTarget, setSnoozeTarget] = useState<CorrelationRule | null>(null);
  const [snoozeHours, setSnoozeHours] = useState(24);
  const [snoozeReason, setSnoozeReason] = useState("");
  const snoozeMutation = useMutation({
    mutationFn: async ({ id, hours, reason }: { id: string; hours: number; reason: string }) =>
      apiJson(`/api/siem/correlation-rules/${id}/suppress`, "POST", { hours, reason }),
    onSuccess: (data: any) => {
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules'] });
      setSnoozeTarget(null);
      setSnoozeReason("");
      toast({ title: "Rule snoozed", description: `No alerts from it until ${formatDateTime(data?.suppressedUntil)}; the alerts it swallows are counted on the row.` });
    },
    onError: (err: any) => {
      toast({ title: "Snooze failed", description: err?.message || "Could not snooze the rule.", variant: "destructive" });
    },
  });
  const snoozedUntil = (rule: CorrelationRule): Date | null => {
    const raw = rule.ruleLogic?.suppressedUntil;
    if (!raw) return null;
    const d = new Date(raw);
    return !isNaN(d.getTime()) && d.getTime() > Date.now() ? d : null;
  };

  // The rule whose delete is being confirmed: the dialog says how many alerts
  // it produced and that they stay linked (restorable from version history).
  const [deleteTarget, setDeleteTarget] = useState<CorrelationRule | null>(null);
  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      return apiJson(`/api/siem/correlation-rules/${id}`, 'DELETE');
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules'] });
      queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules/stats'] });
      setDeleteTarget(null);
      toast({ title: "Rule deleted", description: "Its alerts keep their link; restore it from History to reattach them." });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to delete rule.", variant: "destructive" });
    }
  });

  const toggleMutation = useMutation({
    mutationFn: async ({ id, isEnabled }: { id: string; isEnabled: boolean }) => {
      return apiJson(`/api/siem/correlation-rules/${id}`, 'PATCH', { isEnabled });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules'] });
      queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules/stats'] });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to toggle rule.", variant: "destructive" });
    },
  });

  // A child's opt-out of an inherited rule (where the owner allows it): the
  // engine stops evaluating that rule for THIS tenant at its next refresh.
  const optOutMutation = useMutation({
    mutationFn: async ({ id, optOut }: { id: string; optOut: boolean }) =>
      apiJson(`/api/siem/correlation-rules/${id}/opt-out`, optOut ? "POST" : "DELETE", optOut ? { reason: "opted out from the rules page" } : undefined),
    onSuccess: (_data: any, vars) => {
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules'] });
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules/stats'] });
      toast({ title: vars.optOut ? "Opted out" : "Opted back in", description: vars.optOut ? "This inherited rule stops applying to your tenant at the engine's next refresh (within two minutes)." : "This inherited rule applies to your tenant again at the engine's next refresh." });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Could not change the opt-out.", variant: "destructive" });
    },
  });

  const aiGenerateMutation = useMutation({
    mutationFn: async (description: string) => {
      setAiGeneratedRule(null);
      setAiExplanation("");
      return apiJson('/api/siem/correlation-rules/ai-generate', 'POST', { description });
    },
    onSuccess: (data: any) => {
      if (data.success && data.rule) {
        setAiGeneratedRule(data.rule);
        setAiExplanation(data.explanation);
        setAiValidation(data.validation ?? null);
        const issues = data.validation?.issues?.length ?? 0;
        toast({
          title: issues ? `Rule generated with ${issues} issue${issues === 1 ? "" : "s"}` : "Rule generated",
          description: issues ? "The save route would refuse it as is — see the issues under the draft." : "Review the draft, then apply it to the editor.",
          variant: issues ? "destructive" : undefined,
        });
      } else {
        toast({ title: "Generation failed", description: data.error || data.explanation || "Could not generate rule.", variant: "destructive" });
      }
    },
    onError: (error: any) => {
      // The model is whatever is assigned to Rule Generation on the AI Task
      // Assignments page — any provider. This used to tell every failure to
      // "set up the Anthropic API key".
      const errorMsg = /no model|not configured|No AI model/i.test(error?.message ?? "")
        ? "No model is assigned to Rule Generation (Settings → AI Models → Task Assignments), or none is reachable."
        : error?.message || "Failed to generate rule with AI.";
      toast({ title: "Error", description: errorMsg, variant: "destructive" });
    }
  });

  // Backtest a rule against the past N days of logs without firing alerts. A
  // saved rule goes by id; the editor's unsaved body goes as-is — both run the
  // production evaluator on the server (server/ruleEvaluator.ts), so what this
  // reports is what the engine would have done. The window is the analyst's
  // choice; it used to be a hard-coded 7 days.
  const [backtestResult, setBacktestResult] = useState<any | null>(null);
  const [backtestOpen, setBacktestOpen] = useState(false);
  const [backtestDays, setBacktestDays] = useState(7);
  const [lastBacktestTarget, setLastBacktestTarget] = useState<{ ruleId?: string; body?: Record<string, unknown> } | null>(null);
  const backtestMutation = useMutation({
    mutationFn: async ({ ruleId, body, days }: { ruleId?: string; body?: Record<string, unknown>; days: number }) =>
      ruleId
        ? apiJson(`/api/siem/correlation-rules/${ruleId}/backtest`, "POST", { days })
        : apiJson(`/api/siem/correlation-rules/backtest`, "POST", { rule: body, days }),
    onSuccess: (data: any, vars) => {
      setBacktestResult(data);
      setLastBacktestTarget({ ruleId: vars.ruleId, body: vars.body });
      setBacktestOpen(true);
      toast({
        title: `Backtest: ${data?.matchingEvents ?? 0} match(es), ${data?.wouldHaveFired ?? 0} firing(s) over ${data?.period ?? "?"}`,
        description: data?.truncated
          ? `The replay stopped early after ${data?.totalEvents?.toLocaleString?.() ?? data?.totalEvents} events — see the covered span.`
          : (data?.recommendation || `${data?.wouldHaveFired ?? 0} alert(s) would have fired.`),
      });
    },
    onError: (error: any) => {
      toast({ title: "Backtest failed", description: error?.message || "Operation failed", variant: "destructive" });
    },
  });
  // The editor's current body in the shape the evaluator compiles (the same
  // shape createMutation/updateMutation persist), so an unsaved rule can be
  // tested and backtested before it exists.
  const formRuleBody = (): Record<string, unknown> => {
    const conditions = stripConditionKeys(formData.ruleLogic?.conditions ?? []);
    return {
      id: selectedRule?.id ?? null,
      name: formData.name || "unsaved rule",
      conditions,
      ruleLogic: { ...formData.ruleLogic, conditions },
      timeWindowMinutes: formData.ruleLogic?.timeWindow,
      severity: formData.severity,
    };
  };
  const BACKTEST_WINDOWS = [1, 3, 7, 14, 30, 90];

  // Tuning from a backtest of the rule being edited: change the form, then
  // replay the changed rule at once, so the effect is on screen beside the cause.
  const backtestIsOfEditor = !!lastBacktestTarget?.body && (isCreateOpen || !!selectedRule);
  const retuneFromBacktest = (change: (rl: typeof formData.ruleLogic) => typeof formData.ruleLogic) => {
    const ruleLogic = change(formData.ruleLogic);
    setFormData((prev) => ({ ...prev, ruleLogic }));
    const conditions = stripConditionKeys(ruleLogic?.conditions ?? []);
    backtestMutation.mutate({
      body: { ...formRuleBody(), conditions, ruleLogic: { ...ruleLogic, conditions }, timeWindowMinutes: ruleLogic?.timeWindow },
      days: backtestDays,
    });
  };
  const excludeFromBacktest = (field: string, value: string) => retuneFromBacktest((rl) => ({
    ...rl, conditions: [...(rl?.conditions ?? []), { field, operator: "not_equals", value, _key: nextConditionKey() }],
  }));

  const applyAIGeneratedRule = () => {
    if (aiGeneratedRule) {
      setFormData({
        name: aiGeneratedRule.name || "",
        description: aiGeneratedRule.description || "",
        severity: aiGeneratedRule.severity || "medium",
        category: aiGeneratedRule.category || "threat_detection",
        mitreAttackIds: (aiGeneratedRule.mitreAttackIds || []).join(', '),
        ruleLogic: {
          conditions: withConditionKeys(aiGeneratedRule.conditions?.length ? aiGeneratedRule.conditions : [newCondition()]),
          // AI emits timeWindow in SECONDS (preview shows `${timeWindow}s`) but this
          // field is MINUTES — writing it raw saved a 300s rule as 300 minutes (5h).
          timeWindow: Math.max(1, Math.round((aiGeneratedRule.timeWindow || 300) / 60)),
          threshold: aiGeneratedRule.threshold || 1,
          groupBy: aiGeneratedRule.groupBy || null,
          uniqueField: aiGeneratedRule.uniqueField || null,
          // An expression no engine evaluates is never carried into the form.
          customExpression: ""
        },
        // A generated rule starts DISABLED, like an AI SOAR draft: it is a
        // draft until a human has read its conditions, and a wrong one going
        // live on save spams the alert queue (2026-10-09).
        isEnabled: false,
        appliesToChildren: false,
        childMayDisable: false,
      });
      setLegacyExpression("");
      setIsAIGenerateOpen(false);
      setIsCreateOpen(true);
      setAiGeneratedRule(null);
      setAiValidation(null);
      setAiPrompt("");
      toast({ title: "Rule applied to the editor", description: "Review the conditions and grouping, save, then enable it when you are satisfied." });
    }
  };

  const resetForm = () => {
    setDraftNotes([]);
    setFormData({
      name: "",
      description: "",
      severity: "medium",
      category: "threat_detection",
      mitreAttackIds: "",
      ruleLogic: {
        conditions: [newCondition()],
        timeWindow: 5,
        threshold: 1,
        groupBy: null,
        uniqueField: null,
        customExpression: ""
      },
      isEnabled: true,
      appliesToChildren: false,
      childMayDisable: false,
    });
    setLegacyExpression("");
  };

  const safeRules = Array.isArray(rules) ? rules : [];
  const activeRules = safeRules.filter((r: CorrelationRule) => r?.isEnabled).length;

  // One way to open the editor on a rule: the row's Edit button and the ?rule= link both use it.
  const openEditor = (rule: CorrelationRule) => {
    setSelectedRule(rule);
    const ruleLogicData = rule.ruleLogic || { conditions: [], timeWindow: 5, threshold: 1, customExpression: "" };
    // Prefer top-level conditions over ruleLogic.conditions
    const existingConditions =
      (rule.conditions?.length ? rule.conditions : null) ??
      (ruleLogicData.conditions?.length ? ruleLogicData.conditions : null) ??
      [newCondition()];
    setFormData({
      name: rule.name,
      description: rule.description || "",
      severity: rule.severity,
      category: rule.category,
      mitreAttackIds: rule.mitreAttackIds?.join(', ') || "",
      ruleLogic: {
        ...ruleLogicData,
        // The window the engine runs (minutes). Shipped rules carry no
        // ruleLogic.timeWindow, so this field opened BLANK on 1,300 rules and
        // a save wrote 5 back; the seeder's copy was in seconds (2026-10-12).
        timeWindow: rule.timeWindowMinutes ?? ruleLogicData.timeWindow ?? 5,
        conditions: withConditionKeys(existingConditions),
        // Always "" on save: the server refuses a non-empty one, and a
        // legacy expression is inert anyway (notice below).
        customExpression: ""
      },
      isEnabled: rule.isEnabled,
      appliesToChildren: rule.appliesToChildren === true,
      childMayDisable: rule.childMayDisable === true,
    });
    setLegacyExpression(String(ruleLogicData.customExpression ?? "").trim());
  };
  useEffect(() => {
    if (!linkedRule) return;
    openEditor(linkedRule);
    setHighlightedRuleId(linkedRule.id);
    // Scroll the row into view when it is on this page; a later page keeps the editor only.
    setTimeout(() => document.querySelector(`[data-testid="rule-row-${linkedRule.id}"]`)?.scrollIntoView({ block: "center" }), 50);
    // Keyed on the fetched rule alone: openEditor reads only the rule passed to it.
  }, [linkedRule]);

  return (
    <RoleGuard minimum="content_developer" fallback="page">
    <div>
      {!embedded && <SIEMNavigation title="Correlation Rules" />}
      
      <PageContainer wide>
          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="text-2xl font-semibold text-foreground" data-testid="page-title">
                Correlation Rules
              </h1>
              <p className="text-sm text-muted-foreground">
                Create and manage detection rules with MITRE ATT&CK mapping
              </p>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" onClick={() => queryClient.invalidateQueries({ queryKey: ['/api/siem/correlation-rules'] })}>
                <RefreshCw className="h-4 w-4 mr-2" />
                Refresh
              </Button>
              <Button 
                variant="outline" 
                onClick={() => setIsAIGenerateOpen(true)} 
                data-testid="btn-ai-generate-rule"
                className="bg-gradient-to-r from-purple-500 to-blue-500 text-zinc-50 border-0 hover:from-purple-600 hover:to-blue-600"
              >
                <Sparkles className="h-4 w-4 mr-2" />
                AI Generate
              </Button>
              <Button
                variant="outline"
                onClick={async () => {
                  try {
                    await apiDownload("/api/siem/correlation-rules/sigma-export", `exsiem-rules-${new Date().toISOString().slice(0, 10)}.yml`, "POST", {});
                  } catch (err: any) {
                    toast({ title: "Export failed", description: err?.message || "Could not export rules as Sigma.", variant: "destructive" });
                  }
                }}
                data-testid="btn-export-sigma-all"
                title="Export every rule in this tenant as Sigma YAML (one multi-document file, re-importable losslessly)"
              >
                <FileDown className="h-4 w-4 mr-2" />
                Export Sigma
              </Button>
              <Button variant="outline" onClick={() => setPackOpen(true)} data-testid="btn-share-rules"
                title="Export rules and parsers as one signed file, or import a pack into this tenant or many at once">
                <Share2 className="h-4 w-4 mr-2" />
                Share
              </Button>
              <Button onClick={() => setIsCreateOpen(true)} data-testid="btn-create-rule">
                <Plus className="h-4 w-4 mr-2" />
                Create Rule
              </Button>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-4 mb-6">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Total Rules</p>
                    <p className="text-3xl font-bold text-blue-600">{rulesStats?.total ?? rules.length}</p>
                    {(rulesStats?.inherited ?? 0) > 0 && (
                      <p className="text-xs text-muted-foreground" data-testid="text-rules-inherited">incl. {rulesStats?.inherited} inherited from the parent tenant</p>
                    )}
                    {(rulesStats?.propagated ?? 0) > 0 && (
                      <p className="text-xs text-muted-foreground" data-testid="text-rules-propagated">{rulesStats?.propagated} applied to child tenants</p>
                    )}
                  </div>
                  <GitBranch className="h-8 w-8 text-blue-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Active Rules</p>
                    <p className="text-3xl font-bold text-green-600">{rulesStats?.active ?? activeRules}</p>
                  </div>
                  <CheckCircle className="h-8 w-8 text-green-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">MITRE Techniques</p>
                    <p className="text-3xl font-bold text-purple-600">{rulesStats?.mitreTechniques ?? 0}</p>
                  </div>
                  <Target className="h-8 w-8 text-purple-500" />
                </div>
              </CardContent>
            </Card>
          </div>

          <Card className="mb-6" data-testid="card-noisiest-rules">
            <CardHeader className="pb-3">
              <CardTitle className="text-base">Noisiest rules</CardTitle>
              <CardDescription>
                Ranked by analyst verdicts — a false positive on an alert, or on the offense it was stitched into, counts against the rule that fired. Precision is true positives over every verdict.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {noisiest.length === 0 ? (
                <p className="text-sm text-muted-foreground" data-testid="noisiest-empty">
                  No rule has a false-positive verdict yet. Marking an alert or an offense as a false positive ranks its rule here.
                </p>
              ) : (
                <ul className="divide-y" data-testid="noisiest-list">
                  {noisiest.map((r) => (
                    <li key={r.ruleId} className="flex items-center justify-between gap-4 py-2 text-sm" data-testid={`noisiest-${r.ruleId}`}>
                      <span className="truncate font-medium">{r.ruleName}</span>
                      <span className="shrink-0 text-xs text-muted-foreground">
                        {r.falsePositives} false positive{r.falsePositives === 1 ? "" : "s"} · {r.truePositives} true · precision {pct(r.precision)} · {r.untriaged} untriaged of {r.fired} fired
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>

          <Card className="mb-6">
            <CardContent className="pt-6">
              <div className="relative">
                <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search rules..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="pl-10"
                  data-testid="input-search"
                />
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-2" data-testid="rules-list-controls">
                <Select value={sortBy} onValueChange={(v) => setSortBy(v as (typeof RULE_SORTS)[number]["value"])}>
                  <SelectTrigger className="h-8 w-48 text-xs" data-testid="select-rules-sort" aria-label="Sort rules">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {RULE_SORTS.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}
                  </SelectContent>
                </Select>
                <Select value={severityFilter} onValueChange={setSeverityFilter}>
                  <SelectTrigger className="h-8 w-36 text-xs" data-testid="select-rules-severity" aria-label="Filter by severity">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All severities</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={enabledFilter} onValueChange={(v) => setEnabledFilter(v as "all" | "true" | "false")}>
                  <SelectTrigger className="h-8 w-36 text-xs" data-testid="select-rules-enabled" aria-label="Filter by state">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">Enabled and disabled</SelectItem>
                    <SelectItem value="true">Enabled only</SelectItem>
                    <SelectItem value="false">Disabled only</SelectItem>
                  </SelectContent>
                </Select>
                <Input
                  value={mitreFilter}
                  onChange={(e) => setMitreFilter(e.target.value)}
                  placeholder="Technique, e.g. T1110"
                  className="h-8 w-44 text-xs font-mono"
                  data-testid="input-rules-mitre"
                  aria-label="Filter by MITRE technique"
                  title="A base technique also matches its sub-techniques; the search box matches technique ids too"
                />
              </div>
              <div className="mt-3 flex items-center gap-2 text-xs text-muted-foreground">
                <History className="h-3.5 w-3.5" />
                <Label htmlFor="backtest-days" className="text-xs font-normal">Backtest window</Label>
                <Select value={String(backtestDays)} onValueChange={(v) => setBacktestDays(Number(v))}>
                  <SelectTrigger id="backtest-days" className="h-7 w-28 text-xs" data-testid="select-backtest-days">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {BACKTEST_WINDOWS.map((d) => (
                      <SelectItem key={d} value={String(d)}>{d === 1 ? "1 day" : `${d} days`}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <span>— the span each row's backtest replays, using the production evaluator</span>
              </div>
            </CardContent>
          </Card>

          <Card data-testid="card-rules-list">
            <CardHeader>
              <CardTitle>Correlation Rules ({totalRules})</CardTitle>
              <CardDescription>Correlation rules for threat detection and alerting</CardDescription>
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
                </div>
              ) : rulesError ? (
                <div className="text-center py-12 text-red-500">
                  <p>Failed to load correlation rules. Please refresh the page.</p>
                </div>
              ) : rules.length === 0 ? (
                <div className="text-center py-12 text-muted-foreground">
                  <GitBranch className="h-12 w-12 mx-auto mb-4 text-muted-foreground" />
                  <p>No correlation rules found</p>
                  <Button className="mt-4" onClick={() => setIsCreateOpen(true)}>
                    <Plus className="h-4 w-4 mr-2" />
                    Create First Rule
                  </Button>
                </div>
              ) : (
                <>
                <div className="space-y-3">
                  {rules.map((rule: CorrelationRule) => (
                    <div
                      key={rule.id}
                      className={`border rounded-lg p-4 hover:bg-muted/50 transition-colors${highlightedRuleId === rule.id ? " ring-2 ring-primary" : ""}`}
                      data-testid={`rule-row-${rule.id}`}
                    >
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                          <div className="flex items-center gap-2 mb-1">
                            <span className="font-medium text-foreground">{rule.name}</span>
                            <Badge className={severityColors[rule.severity] || 'bg-muted text-foreground'}>{rule.severity}</Badge>
                            <Badge variant="outline">{rule.category.replace('_', ' ')}</Badge>
                            {!rule.isEnabled && (
                              <Badge variant="secondary">Disabled</Badge>
                            )}
                            {rule.inherited && (
                              <Badge variant="outline" className="text-sky-600 border-sky-500/50" data-testid={`badge-inherited-${rule.id}`}
                                title="Evaluated for this tenant from the parent tenant's own rule; read-only here">
                                Inherited from {rule.inheritedFrom ?? "parent tenant"}
                              </Badge>
                            )}
                            {rule.inherited && rule.optedOut && (
                              <Badge variant="secondary" data-testid={`badge-opted-out-${rule.id}`} title="Your tenant opted out: the engine does not evaluate this rule here">Opted out</Badge>
                            )}
                            {!rule.inherited && rule.appliesToChildren && (
                              <Badge variant="outline" className="text-emerald-600 border-emerald-500/50" data-testid={`badge-propagated-${rule.id}`}
                                title={`Evaluated for the ${rule.inheritedBy ?? 0} tenant(s) below through links with propagation on${rule.childMayDisable ? "; children may opt out" : ""}`}>
                                Applies to {rule.inheritedBy ?? 0} child tenant{(rule.inheritedBy ?? 0) === 1 ? "" : "s"}{(rule.optOutCount ?? 0) > 0 ? ` · ${rule.optOutCount} opted out` : ""}
                              </Badge>
                            )}
                            {snoozedUntil(rule) && (
                              <Badge variant="outline" className="text-amber-600 border-amber-500/50" data-testid={`badge-snoozed-${rule.id}`}
                                title={`Snoozed: ${rule.ruleLogic?.suppressReason || "no reason given"} — ${rule.ruleLogic?.suppressedHits ?? 0} alert(s) swallowed so far`}>
                                Snoozed until {formatDateTime(snoozedUntil(rule))} · {rule.ruleLogic?.suppressedHits ?? 0} swallowed
                              </Badge>
                            )}
                          </div>
                          <p className="text-sm text-muted-foreground mb-2">{rule.description}</p>
                          <div
                            className="mb-2 flex items-start gap-1.5 rounded bg-muted/50 px-2 py-1"
                            data-testid={`rule-logic-${rule.id}`}
                            title="Match logic — the fields, operators, threshold and window this rule evaluates"
                          >
                            <Code className="mt-0.5 h-3 w-3 shrink-0 text-muted-foreground" />
                            <code className="font-mono text-[11px] leading-relaxed text-foreground/80 break-words">
                              {summarizeRuleLogic(rule)}
                            </code>
                          </div>
                          <div className="flex items-center gap-4 text-xs text-muted-foreground">
                            {rule.mitreAttackIds && rule.mitreAttackIds.length > 0 && (
                              <span className="flex items-center gap-1">
                                <Target className="h-3 w-3" />
                                MITRE: {rule.mitreAttackIds.join(', ')}
                              </span>
                            )}
                            <span>Matches: {rule.matchCount || 0}</span>
                            <span data-testid={`rule-efficacy-${rule.id}`} title="Analyst verdicts on this rule's alerts and the offenses they were stitched into — joined on every row by the list">
                              Fired: {rule.fired ?? 0} · False positives: {rule.falsePositives ?? 0} · Precision: {pct(rule.precision)}
                            </span>
                            {(rule.fired ?? 0) > 0 && (
                              <Link
                                href={`/siem-alerts?ruleId=${rule.id}`}
                                className="text-primary underline-offset-2 hover:underline"
                                data-testid={`link-rule-alerts-${rule.id}`}
                                title="The alerts this rule produced, on the SIEM Alerts page"
                              >
                                Recent alerts ({rule.openAlerts ?? 0} open)
                              </Link>
                            )}
                            {parseDate(rule.lastFired) ? (
                              <span>Last fired: {formatDateTime(rule.lastFired)}</span>
                            ) : parseDate(rule.lastTriggered) && (
                              <span>Last triggered: {formatDateTime(rule.lastTriggered)}</span>
                            )}
                          </div>
                        </div>
                        {rule.inherited ? (
                          // Read-only here: the parent edits it, once, for every tenant it reaches.
                          <div className="flex items-center gap-2" data-testid={`row-readonly-${rule.id}`}>
                            <span className="text-xs text-muted-foreground">Read-only</span>
                            {rule.childMayDisable && (
                              <Button size="sm" variant="outline"
                                onClick={() => optOutMutation.mutate({ id: rule.id, optOut: !rule.optedOut })}
                                disabled={optOutMutation.isPending}
                                data-testid={`btn-opt-${rule.optedOut ? "in" : "out"}-${rule.id}`}
                                title={rule.optedOut ? "Apply this inherited rule to your tenant again" : "Stop applying this inherited rule to your tenant (the parent allows it)"}>
                                {rule.optedOut ? "Opt back in" : "Opt out"}
                              </Button>
                            )}
                            <Button size="sm" variant="ghost" className="text-blue-500 hover:text-blue-700" onClick={() => setTestRule(rule)} data-testid={`btn-test-${rule.id}`} title="Test this rule">
                              <FlaskConical className="h-4 w-4" />
                            </Button>
                          </div>
                        ) : (
                        <div className="flex items-center gap-2">
                          <Switch
                            checked={rule.isEnabled}
                            onCheckedChange={(checked) => toggleMutation.mutate({ id: rule.id, isEnabled: checked })}
                            data-testid={`switch-enable-${rule.id}`}
                            aria-label={`${rule.isEnabled ? 'Disable' : 'Enable'} rule ${rule.name}`}
                          />
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-blue-500 hover:text-blue-700"
                            onClick={() => setTestRule(rule)}
                            data-testid={`btn-test-${rule.id}`}
                            title="Test this rule"
                          >
                            <FlaskConical className="h-4 w-4" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => openEditor(rule)}
                            data-testid={`btn-edit-${rule.id}`}
                            aria-label={`Edit ${rule.name}`}
                            title={`Edit ${rule.name}`}
                          >
                            <Edit className="h-4 w-4" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-purple-500 hover:text-purple-700"
                            onClick={() => backtestMutation.mutate({ ruleId: rule.id, days: backtestDays })}
                            disabled={backtestMutation.isPending && backtestMutation.variables?.ruleId === rule.id}
                            title={`Backtest against the last ${backtestDays} day(s) of logs with the production evaluator — how many alerts this rule would have produced`}
                            data-testid={`btn-backtest-${rule.id}`}
                          >
                            {backtestMutation.isPending && backtestMutation.variables?.ruleId === rule.id ? (
                              <Loader2 className="h-4 w-4 animate-spin" />
                            ) : (
                              <History className="h-4 w-4" />
                            )}
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={async () => {
                              try {
                                await apiDownload(`/api/siem/correlation-rules/${rule.id}/sigma?download=1`, `${rule.name.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 60) || "rule"}.yml`);
                              } catch (err: any) {
                                toast({ title: "Export failed", description: err?.message || "Could not export this rule as Sigma.", variant: "destructive" });
                              }
                            }}
                            data-testid={`btn-sigma-${rule.id}`}
                            aria-label={`Export ${rule.name} as Sigma`}
                            title="Export as Sigma YAML"
                          >
                            <FileDown className="h-4 w-4" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-amber-600 hover:text-amber-700"
                            onClick={() => { setSnoozeTarget(rule); setSnoozeHours(24); setSnoozeReason(""); }}
                            data-testid={`btn-snooze-${rule.id}`}
                            aria-label={`Snooze ${rule.name}`}
                            title="Snooze — the engine skips this rule for a while and counts what it would have alerted on"
                          >
                            <BellOff className="h-4 w-4" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => setHistoryRule(rule)}
                            data-testid={`btn-history-${rule.id}`}
                            aria-label={`Version history for ${rule.name}`}
                            title="Version history — every change to this rule, with a diff, and restore"
                          >
                            <Clock className="h-4 w-4" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-red-500 hover:text-red-700"
                            onClick={() => setDeleteTarget(rule)}
                            data-testid={`btn-delete-${rule.id}`}
                            aria-label={`Delete ${rule.name}`}
                            title={`Delete ${rule.name}`}
                           disabled={deleteMutation.isPending && deleteMutation.variables === rule.id}>
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
                {pageCount > 1 && (
                  <div className="flex items-center justify-between mt-4 text-sm text-muted-foreground">
                    <span data-testid="rules-page-info">
                      Showing {page * PAGE_SIZE + 1}–{page * PAGE_SIZE + rules.length} of {totalRules}
                    </span>
                    <div className="flex items-center gap-2">
                      <Button variant="outline" size="sm" disabled={page === 0}
                        onClick={() => setPage((p) => Math.max(0, p - 1))} data-testid="button-prev-page">
                        Previous
                      </Button>
                      <span data-testid="rules-page-indicator">Page {page + 1} of {pageCount}</span>
                      <Button variant="outline" size="sm" disabled={page + 1 >= pageCount}
                        onClick={() => setPage((p) => p + 1)} data-testid="button-next-page">
                        Next
                      </Button>
                    </div>
                  </div>
                )}
                </>
              )}
            </CardContent>
          </Card>
        </PageContainer>

      <Dialog open={isCreateOpen || !!selectedRule} onOpenChange={(open) => {
        if (!open) {
          setIsCreateOpen(false);
          setSelectedRule(null);
          resetForm();
        }
      }}>
        <DialogContent className="max-w-4xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{selectedRule ? 'Edit Rule' : 'Create Correlation Rule'}</DialogTitle>
          </DialogHeader>
          {selectedRule && (
            <div className="flex flex-wrap items-center gap-3 rounded border bg-muted/40 px-3 py-2 text-xs" data-testid="editor-efficacy-row">
              <span className="font-medium">What this rule has done:</span>
              <span>fired {selectedRule.fired ?? 0}</span>
              <span>· {selectedRule.falsePositives ?? 0} false positive{(selectedRule.falsePositives ?? 0) === 1 ? "" : "s"}</span>
              <span>· {selectedRule.truePositives ?? 0} true</span>
              <span>· precision {pct(selectedRule.precision)}</span>
              <span>· {selectedRule.untriaged ?? 0} untriaged</span>
              {selectedRule.lastFired && !isNaN(new Date(selectedRule.lastFired).getTime()) && (
                <span>· last fired {formatDateTime(selectedRule.lastFired)}</span>
              )}
              <Link href={`/siem-alerts?ruleId=${selectedRule.id}`} className="ml-auto text-primary underline-offset-2 hover:underline" data-testid="link-editor-rule-alerts">
                Recent alerts ({selectedRule.openAlerts ?? 0} open) →
              </Link>
            </div>
          )}
          <div className="space-y-4">
            <div>
              <Label htmlFor="name">Rule Name</Label>
              <Input
                id="name"
                value={formData.name}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                placeholder="e.g., Brute Force Detection"
                data-testid="input-rule-name"
              />
            </div>
            <div>
              <Label htmlFor="description">Description</Label>
              <Textarea
                id="description"
                value={formData.description}
                onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                placeholder="Describe what this rule detects..."
                data-testid="input-rule-description"
              />
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <Label htmlFor="severity">Severity</Label>
                <Select value={formData.severity} onValueChange={(v) => setFormData({ ...formData, severity: v })}>
                  <SelectTrigger data-testid="select-severity">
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
              <div>
                <Label htmlFor="category">Category</Label>
                <Select value={formData.category} onValueChange={(v) => setFormData({ ...formData, category: v })}>
                  <SelectTrigger data-testid="select-category">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="threat_detection">Threat Detection</SelectItem>
                    <SelectItem value="anomaly_detection">Anomaly Detection</SelectItem>
                    <SelectItem value="compliance">Compliance</SelectItem>
                    <SelectItem value="behavioral">Behavioral</SelectItem>
                    <SelectItem value="network">Network</SelectItem>
                    <SelectItem value="endpoint">Endpoint</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div>
              <Label htmlFor="mitre">MITRE ATT&CK IDs (comma-separated)</Label>
              <Input
                id="mitre"
                value={formData.mitreAttackIds}
                onChange={(e) => setFormData({ ...formData, mitreAttackIds: e.target.value })}
                placeholder="e.g., T1078, T1110, T1486"
                data-testid="input-mitre-ids"
              />
            </div>
            {/* Rule Logic Section */}
            <div className="border rounded-lg p-4 space-y-4">
              <div className="flex items-center justify-between">
                <Label className="text-base font-semibold">Detection Logic</Label>
                <span className="text-xs text-muted-foreground">conditions AND-ed, then counted per window</span>
              </div>
              {legacyExpression && (
                <div className="rounded border-l-4 border-amber-500 bg-amber-500/10 p-2 text-xs" data-testid="notice-legacy-custom-expression">
                  This rule carried a Custom Logic expression that no engine evaluates (<code className="font-mono">{legacyExpression.slice(0, 120)}</code>).
                  Only the conditions below are run. Saving clears the expression.
                </div>
              )}

                <div className="space-y-4">
                  {/* Condition builder */}
                  <div className="space-y-2">
                    {draftNotes.length > 0 && (
                      <div className="rounded-lg border border-amber-500/50 bg-amber-500/10 p-3 text-xs" data-testid="panel-rule-draft-notes">
                        <p className="font-medium text-foreground mb-1">Opened from a Detection Rules draft — review before saving:</p>
                        <ul className="list-disc pl-5 text-muted-foreground">{draftNotes.map((n, i) => <li key={i}>{n}</li>)}</ul>
                      </div>
                    )}
                    {/* A rule usually starts from an event someone is looking at. The
                        first click replaces the editor's blank starter condition. */}
                    <RuleSampleStarter
                      key={sampleLine || "blank"}
                      initialLine={sampleLine}
                      onAdd={(c) => setFormData((prev) => {
                        const cur = prev.ruleLogic?.conditions ?? [];
                        const kept = cur.filter((x: any) => !(x.field === "message" && (x.operator ?? "contains") === "contains" && !String(x.value ?? "").trim()));
                        return { ...prev, ruleLogic: { ...prev.ruleLogic, conditions: [...kept, { ...c, _key: nextConditionKey() }] } };
                      })}
                    />
                    <div className="flex items-center justify-between">
                      <Label className="text-sm font-medium">Conditions <span className="text-muted-foreground font-normal">(all must match)</span></Label>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => setFormData({
                          ...formData,
                          ruleLogic: {
                            ...formData.ruleLogic,
                            conditions: [
                              ...(formData.ruleLogic?.conditions ?? []),
                              newCondition()
                            ]
                          }
                        })}
                        data-testid="btn-add-condition"
                      >
                        <Plus className="h-3 w-3 mr-1" />
                        Add Condition
                      </Button>
                    </div>
                    {(formData.ruleLogic?.conditions ?? []).map((cond: any, idx: number) => {
                      const opMeta = CORRELATION_OPERATORS.find((o) => o.value === (cond.operator ?? "contains"));
                      return (
                      <div key={cond._key ?? idx} className="flex items-center gap-2" data-testid={`condition-row-${idx}`}>
                        <ComboboxInput
                          className="w-40 text-xs"
                          placeholder="field (or payload path)"
                          value={cond.field ?? "message"}
                          onValueChange={(v) => {
                            const updated = (formData.ruleLogic?.conditions ?? []).map((c: any, i: number) =>
                              i === idx ? { ...c, field: v } : c
                            );
                            setFormData({ ...formData, ruleLogic: { ...formData.ruleLogic, conditions: updated } });
                          }}
                          options={CORRELATION_FIELDS}
                          data-testid={`select-field-${idx}`}
                        />
                        <Select
                          value={cond.operator ?? "contains"}
                          onValueChange={(v) => {
                            const updated = (formData.ruleLogic?.conditions ?? []).map((c: any, i: number) =>
                              i === idx ? { ...c, operator: v } : c
                            );
                            setFormData({ ...formData, ruleLogic: { ...formData.ruleLogic, conditions: updated } });
                          }}
                        >
                          <SelectTrigger className="w-44 text-xs" data-testid={`select-operator-${idx}`}>
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {CORRELATION_OPERATORS.map((op) => (
                              <SelectItem key={op.value} value={op.value}>{op.label}</SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                        {opMeta?.noValue ? (
                          <div className="flex-1 text-xs text-muted-foreground italic px-2" data-testid={`input-condition-value-${idx}`}>no value needed</div>
                        ) : (cond.operator === "in_referenceset" || cond.operator === "not_in_referenceset") ? (
                          // Pick a set by name rather than typing one. A value the
                          // rule already carries that no longer names a set is kept
                          // visible and flagged, not silently dropped.
                          <div className="flex-1 flex items-center gap-2 min-w-0">
                            <Select
                              value={cond.value ?? ""}
                              onValueChange={(v) => {
                                const updated = (formData.ruleLogic?.conditions ?? []).map((c: any, i: number) =>
                                  i === idx ? { ...c, value: v } : c
                                );
                                setFormData({ ...formData, ruleLogic: { ...formData.ruleLogic, conditions: updated } });
                              }}
                              disabled={referenceSets.length === 0 && !cond.value}
                            >
                              <SelectTrigger className="flex-1 text-xs font-mono" data-testid={`input-condition-value-${idx}`}>
                                <SelectValue placeholder={referenceSets.length === 0 ? "no reference sets yet" : "pick a reference set"} />
                              </SelectTrigger>
                              <SelectContent>
                                {referenceSets.map((s) => (
                                  <SelectItem key={s.id} value={s.name}>
                                    {s.name}{typeof s.entryCount === "number" ? ` (${formatNumber(s.entryCount)})` : ""}
                                  </SelectItem>
                                ))}
                                {cond.value && !referenceSets.some((s) => s.name === cond.value) && (
                                  <SelectItem value={cond.value}>{cond.value} (no such set)</SelectItem>
                                )}
                              </SelectContent>
                            </Select>
                            <Link href="/reference-sets" className="text-xs text-primary underline-offset-2 hover:underline whitespace-nowrap" title="Manage reference sets">
                              manage
                            </Link>
                          </div>
                        ) : (
                          <ComboboxInput
                            className="flex-1 text-xs font-mono"
                            placeholder={
                              cond.operator === "regex" || cond.operator === "not_regex"
                                ? "(?i)failed\\s+login"
                                : opMeta?.list ? "value1, value2, …" : "value to match"
                            }
                            value={cond.value ?? ""}
                            onValueChange={(v) => {
                              const updated = (formData.ruleLogic?.conditions ?? []).map((c: any, i: number) =>
                                i === idx ? { ...c, value: v } : c
                              );
                              setFormData({ ...formData, ruleLogic: { ...formData.ruleLogic, conditions: updated } });
                            }}
                            options={valueSuggestionsFor(cond.field ?? "").map((v) => ({ value: v }))}
                            data-testid={`input-condition-value-${idx}`}
                          />
                        )}
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          className="text-red-400 hover:text-red-600 shrink-0"
                          disabled={(formData.ruleLogic?.conditions ?? []).length <= 1}
                          onClick={() => {
                            const updated = (formData.ruleLogic?.conditions ?? []).filter((_: any, i: number) => i !== idx);
                            setFormData({ ...formData, ruleLogic: { ...formData.ruleLogic, conditions: updated } });
                          }}
                          data-testid={`btn-remove-condition-${idx}`}
                          aria-label="Remove condition"
                          title="Remove condition"
                        >
                          <XCircle className="h-4 w-4" />
                        </Button>
                      </div>
                      );
                    })}
                  </div>

                  {/* Threshold / time window / grouping — the four knobs the engine reads from ruleLogic */}
                  <div className="grid grid-cols-2 gap-4 pt-2 border-t">
                    <div>
                      <Label htmlFor="timeWindow">Time Window (minutes)</Label>
                      <NumberInput
                        id="timeWindow"
                        value={formData.ruleLogic.timeWindow}
                        onValueChange={(v) => setFormData({
                          ...formData,
                          ruleLogic: { ...formData.ruleLogic, timeWindow: v }
                        })}
                        fallback={5}
                        data-testid="input-time-window"
                      />
                    </div>
                    <div>
                      <Label htmlFor="threshold">Threshold (event count)</Label>
                      <NumberInput
                        id="threshold"
                        value={formData.ruleLogic.threshold}
                        onValueChange={(v) => setFormData({
                          ...formData,
                          ruleLogic: { ...formData.ruleLogic, threshold: v }
                        })}
                        fallback={1}
                        data-testid="input-threshold"
                      />
                    </div>
                    <div>
                      <Label htmlFor="group-by">Group by <span className="text-muted-foreground font-normal">(count per entity)</span></Label>
                      <ComboboxInput
                        className="text-xs"
                        placeholder="none — count across the tenant"
                        value={formData.ruleLogic.groupBy ?? ""}
                        onValueChange={(v) => setFormData({
                          ...formData,
                          ruleLogic: { ...formData.ruleLogic, groupBy: v || null }
                        })}
                        options={CORRELATION_FIELDS}
                        data-testid="select-group-by"
                      />
                      <p className="text-[11px] text-muted-foreground mt-1">e.g. sourceIp — "N events from the same source", one alert per source per window.</p>
                    </div>
                    <div>
                      <Label htmlFor="unique-field">Distinct field <span className="text-muted-foreground font-normal">(count distinct values)</span></Label>
                      <ComboboxInput
                        className="text-xs"
                        placeholder="none — count events"
                        value={formData.ruleLogic.uniqueField ?? ""}
                        onValueChange={(v) => setFormData({
                          ...formData,
                          ruleLogic: { ...formData.ruleLogic, uniqueField: v || null }
                        })}
                        options={CORRELATION_FIELDS}
                        data-testid="select-unique-field"
                      />
                      <p className="text-[11px] text-muted-foreground mt-1">e.g. user — the threshold counts DISTINCT users, not events (password spray, port scan).</p>
                    </div>
                  </div>
                </div>
            </div>

            <div className="flex items-center gap-2">
              <Switch
                checked={formData.isEnabled}
                onCheckedChange={(checked) => setFormData({ ...formData, isEnabled: checked })}
                data-testid="switch-enabled"
              />
              <Label>Enable Rule</Label>
            </div>
            {hasDescendants && !selectedRule?.inherited && (
              <div className="rounded-md border border-border p-3 space-y-3" data-testid="editor-propagation">
                <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Child tenants</p>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <Label htmlFor="switch-applies-to-children" className="text-sm font-medium">Applies to child tenants</Label>
                    <p className="text-xs text-muted-foreground mt-0.5">Evaluated for every tenant below this one whose links have policy propagation on — from this one rule, never a copy. Alerts land in the child. Edit it here and every child follows at the next refresh.</p>
                  </div>
                  <Switch id="switch-applies-to-children" checked={formData.appliesToChildren}
                    onCheckedChange={(checked) => setFormData({ ...formData, appliesToChildren: checked, childMayDisable: checked ? formData.childMayDisable : false })}
                    data-testid="switch-applies-to-children" />
                </div>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <Label htmlFor="switch-child-may-disable" className="text-sm font-medium">Children may disable it</Label>
                    <p className="text-xs text-muted-foreground mt-0.5">Lets a child tenant opt out of this rule for itself. Off, a child can see it (where the link allows) but never switch it off.</p>
                  </div>
                  <Switch id="switch-child-may-disable" checked={formData.childMayDisable} disabled={!formData.appliesToChildren}
                    onCheckedChange={(checked) => setFormData({ ...formData, childMayDisable: checked })}
                    data-testid="switch-child-may-disable" />
                </div>
              </div>
            )}
          </div>
          <DialogFooter className="sm:justify-between">
            {/* The body on screen can be tested and backtested before it is
                saved: both run the production evaluator on the server. */}
            <div className="flex gap-2">
              <Button
                variant="outline"
                onClick={() => setTestRule({ ...formRuleBody(), mitreAttackIds: formData.mitreAttackIds.split(",").map((s) => s.trim()).filter(Boolean) } as any)}
                disabled={!(formData.ruleLogic?.conditions ?? []).length}
                data-testid="btn-test-unsaved-rule"
                title="Paste log lines and see the engine's verdict on this rule as it is on screen"
              >
                <FlaskConical className="h-4 w-4 mr-2" />
                Test
              </Button>
              <Button
                variant="outline"
                onClick={() => backtestMutation.mutate({ body: formRuleBody(), days: backtestDays })}
                disabled={backtestMutation.isPending || !(formData.ruleLogic?.conditions ?? []).length}
                data-testid="btn-backtest-unsaved-rule"
                title={`Replay the last ${backtestDays} day(s) of this tenant's logs through this rule as it is on screen`}
              >
                {backtestMutation.isPending && !backtestMutation.variables?.ruleId ? (
                  <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                ) : (
                  <History className="h-4 w-4 mr-2" />
                )}
                Backtest {backtestDays}d
              </Button>
            </div>
            <div className="flex gap-2">
            <Button variant="outline" onClick={() => {
              setIsCreateOpen(false);
              setSelectedRule(null);
              resetForm();
            }}>
              Cancel
            </Button>
            <Button
              onClick={() => {
                if (selectedRule) {
                  updateMutation.mutate({ id: selectedRule.id, data: formData });
                } else {
                  createMutation.mutate(formData);
                }
              }}
              disabled={createMutation.isPending || updateMutation.isPending || !formData.name}
              data-testid="btn-save-rule"
            >
              {(createMutation.isPending || updateMutation.isPending) && (
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              )}
              {selectedRule ? 'Update Rule' : 'Create Rule'}
            </Button>
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* AI Generate Dialog */}
      <Dialog open={isAIGenerateOpen} onOpenChange={setIsAIGenerateOpen}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Brain className="h-5 w-5 text-purple-500" />
              AI Rule Generator
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-4 py-4">
            <div>
              <Label htmlFor="ai-prompt">Describe the threat you want to detect</Label>
              <Textarea
                id="ai-prompt"
                value={aiPrompt}
                onChange={(e) => setAiPrompt(e.target.value)}
                placeholder="Example: Detect when a user fails to login more than 5 times within 10 minutes from the same IP address, which could indicate a brute force attack..."
                rows={4}
                className="mt-2"
                data-testid="textarea-ai-prompt"
              />
              <p className="text-xs text-muted-foreground mt-1">
                Use plain language to describe the security scenario. The AI will create a correlation rule with appropriate conditions, thresholds, and MITRE ATT&CK mappings.
              </p>
            </div>

            {aiGenerateMutation.isPending && (
              <div className="flex items-center justify-center py-8 bg-muted rounded-lg">
                <Loader2 className="h-6 w-6 animate-spin text-purple-500 mr-2" />
                <span className="text-foreground/80">AI is generating your rule...</span>
              </div>
            )}

            {aiGeneratedRule && (
              <div className="bg-gradient-to-r from-purple-50 to-blue-50 dark:from-purple-900/20 dark:to-blue-900/20 p-4 rounded-lg border border-purple-200 dark:border-purple-800">
                <h4 className="font-medium text-purple-900 dark:text-purple-100 mb-2 flex items-center gap-2">
                  <Sparkles className="h-4 w-4" />
                  Generated Rule
                </h4>
                <div className="space-y-2 text-sm">
                  <div><strong>Name:</strong> {aiGeneratedRule.name}</div>
                  <div><strong>Description:</strong> {aiGeneratedRule.description}</div>
                  <div className="flex gap-4">
                    <span><strong>Severity:</strong> <Badge className={severityColors[aiGeneratedRule.severity] || 'bg-muted text-foreground'}>{aiGeneratedRule.severity}</Badge></span>
                    <span><strong>Type:</strong> {aiGeneratedRule.ruleType}</span>
                  </div>
                  <div><strong>Time Window:</strong> {aiGeneratedRule.timeWindow}s | <strong>Threshold:</strong> {aiGeneratedRule.threshold}
                    {aiGeneratedRule.groupBy ? <> | <strong>Per:</strong> {aiGeneratedRule.groupBy}</> : <> | <span className="text-muted-foreground">tenant-wide (no groupBy)</span></>}
                    {aiGeneratedRule.uniqueField ? <> | <strong>Distinct:</strong> {aiGeneratedRule.uniqueField}</> : null}
                  </div>
                  {aiValidation && (aiValidation.issues.length > 0 || aiValidation.warnings.length > 0) && (
                    <div className={`rounded border px-3 py-2 text-xs ${aiValidation.issues.length ? "border-red-300 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200" : "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-700/60 dark:bg-amber-950/40 dark:text-amber-200"}`} data-testid="ai-rule-validation">
                      {aiValidation.issues.length > 0 && (
                        <>
                          <div className="font-medium">The rule editor would refuse this draft as is:</div>
                          <ul className="list-disc list-inside">{aiValidation.issues.map((s, i) => <li key={`i-${i}`}>{s}</li>)}</ul>
                        </>
                      )}
                      {aiValidation.warnings.length > 0 && (
                        <ul className="list-disc list-inside mt-1">{aiValidation.warnings.map((s, i) => <li key={`w-${i}`}>{s}</li>)}</ul>
                      )}
                    </div>
                  )}
                  {aiGeneratedRule.mitreAttackIds?.length > 0 && (
                    <div className="flex items-center gap-2">
                      <strong>MITRE ATT&CK:</strong>
                      {aiGeneratedRule.mitreAttackIds.map((id: string) => (
                        <Badge key={id} variant="outline" className="bg-red-50 text-red-700 dark:bg-red-900/30 dark:text-red-300">{id}</Badge>
                      ))}
                    </div>
                  )}
                  {aiGeneratedRule.conditions?.length > 0 && (
                    <div>
                      <strong>Conditions:</strong>
                      <ul className="list-disc list-inside mt-1 text-muted-foreground">
                        {aiGeneratedRule.conditions.map((c: any, i: number) => (
                          <li key={`${c.field}-${c.operator}-${i}`}>{c.field} {c.operator} "{c.value}"</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
                {aiExplanation && (
                  <p className="text-xs text-muted-foreground mt-3 italic">{aiExplanation}</p>
                )}
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => {
              setIsAIGenerateOpen(false);
              setAiPrompt("");
              setAiGeneratedRule(null);
              setAiExplanation("");
            }}>
              Cancel
            </Button>
            {!aiGeneratedRule ? (
              <Button
                onClick={() => aiGenerateMutation.mutate(aiPrompt)}
                disabled={aiGenerateMutation.isPending || aiPrompt.length < 10}
                className="bg-gradient-to-r from-purple-500 to-blue-500 hover:from-purple-600 hover:to-blue-600"
                data-testid="btn-generate-ai-rule"
              >
                {aiGenerateMutation.isPending ? (
                  <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                ) : (
                  <Sparkles className="h-4 w-4 mr-2" />
                )}
                Generate Rule
              </Button>
            ) : (
              <Button
                onClick={applyAIGeneratedRule}
                className="bg-gradient-to-r from-green-500 to-emerald-500 hover:from-green-600 hover:to-emerald-600"
                data-testid="btn-apply-ai-rule"
              >
                <CheckCircle className="h-4 w-4 mr-2" />
                Use This Rule
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Rule Tester */}
      <Dialog open={!!historyRule} onOpenChange={(open) => { if (!open) setHistoryRule(null); }}>
        <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto" data-testid="dialog-rule-history">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Clock className="h-5 w-5" />
              Version history — {historyRule?.name}
            </DialogTitle>
          </DialogHeader>
          {historyLoading ? (
            <div className="flex items-center gap-2 text-muted-foreground py-6"><Loader2 className="h-4 w-4 animate-spin" /> Loading history…</div>
          ) : !historyData?.versions?.length ? (
            <p className="text-sm text-muted-foreground py-6">
              No versions recorded yet. History starts with this rule's next change; a rule that shipped with ExSIEM gets its baseline captured on first edit.
            </p>
          ) : (
            <div className="space-y-2">
              {historyData.versions.map((v) => (
                <div key={v.version} className="flex items-start justify-between gap-3 rounded-md border border-border p-3" data-testid={`rule-version-${v.version}`}>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <Badge variant="outline">v{v.version}</Badge>
                      <Badge variant={v.action === 'deleted' || v.action === 'auto_disabled' || v.action === 'disabled' ? 'destructive' : 'secondary'}>
                        {v.action.replace('_', ' ')}
                      </Badge>
                      <span className="text-xs text-muted-foreground">
                        {formatDateTime(v.createdAt)} · {v.actorType === 'user' ? (v.actorLabel || 'a user') : v.actorType === 'engine' ? `engine (${v.actorLabel || 'detection engine'})` : v.actorLabel || v.actorType}
                      </span>
                    </div>
                    {v.changedFields.length > 0 && (
                      <p className="text-xs text-muted-foreground mt-1 truncate">Changed: {v.changedFields.join(', ')}</p>
                    )}
                    {v.note && <p className="text-xs text-muted-foreground mt-1">{v.note}</p>}
                  </div>
                  <RoleGuard minimum="content_developer">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={restoreMutation.isPending}
                      onClick={() => {
                        if (confirm(`Restore "${historyRule?.name}" to version ${v.version}? This records a new version; nothing is lost.`)) {
                          restoreMutation.mutate({ id: historyRule!.id, version: v.version });
                        }
                      }}
                      data-testid={`btn-restore-${v.version}`}
                      title={`Restore to v${v.version}`}
                    >
                      <RotateCcw className="h-3.5 w-3.5 mr-1" /> Restore
                    </Button>
                  </RoleGuard>
                </div>
              ))}
              {historyData.total > historyData.versions.length && (
                <p className="text-xs text-muted-foreground">Showing the newest {historyData.versions.length} of {historyData.total} versions.</p>
              )}
            </div>
          )}
        </DialogContent>
      </Dialog>

      <RuleTesterDialog
        rule={testRule}
        open={!!testRule}
        onClose={() => setTestRule(null)}
      />

      {/* Snooze: the rule-level suppression, with a reason and a bounded window. */}
      <Dialog open={!!snoozeTarget} onOpenChange={(o) => { if (!o) setSnoozeTarget(null); }}>
        <DialogContent className="max-w-md" data-testid="dialog-snooze-rule">
          <DialogHeader>
            <DialogTitle>Snooze "{snoozeTarget?.name}"</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            <p className="text-muted-foreground">
              The engine keeps evaluating the rule but creates no alert from it until the snooze ends; every alert it would have
              created is counted on the row, so the cost of the snooze is visible. Editing the rule does not lift it.
            </p>
            <div>
              <Label htmlFor="snooze-hours">For</Label>
              <Select value={String(snoozeHours)} onValueChange={(v) => setSnoozeHours(Number(v))}>
                <SelectTrigger id="snooze-hours" data-testid="select-snooze-hours"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="1">1 hour</SelectItem>
                  <SelectItem value="4">4 hours</SelectItem>
                  <SelectItem value="24">24 hours</SelectItem>
                  <SelectItem value="168">7 days</SelectItem>
                  <SelectItem value="720">30 days</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <Label htmlFor="snooze-reason">Why (kept on the rule)</Label>
              <Input id="snooze-reason" value={snoozeReason} onChange={(e) => setSnoozeReason(e.target.value)} placeholder="e.g. vulnerability scan window until Friday" data-testid="input-snooze-reason" />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setSnoozeTarget(null)}>Cancel</Button>
            <Button
              onClick={() => snoozeTarget && snoozeMutation.mutate({ id: snoozeTarget.id, hours: snoozeHours, reason: snoozeReason.trim() })}
              disabled={snoozeMutation.isPending || !snoozeReason.trim()}
              data-testid="btn-snooze-confirm"
            >
              {snoozeMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              Snooze
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Delete confirmation: the cost is stated — how many alerts the rule
          produced and how many are still open — and so is what survives. */}
      <Dialog open={!!deleteTarget} onOpenChange={(o) => { if (!o) setDeleteTarget(null); }}>
        <DialogContent className="max-w-md" data-testid="dialog-delete-rule">
          <DialogHeader>
            <DialogTitle>Delete "{deleteTarget?.name}"?</DialogTitle>
          </DialogHeader>
          {deleteTarget && (
            <div className="space-y-2 text-sm">
              <p data-testid="text-delete-rule-alerts">
                This rule has produced <strong>{deleteTarget.fired ?? 0}</strong> alert{(deleteTarget.fired ?? 0) === 1 ? "" : "s"}
                {" "}(<strong>{deleteTarget.openAlerts ?? 0}</strong> still open).
              </p>
              <p className="text-muted-foreground">
                Those alerts stay linked to it and will show the rule as deleted. Restoring the rule from its version history
                reattaches them, with its fired and precision figures intact. The rule itself stops evaluating immediately.
              </p>
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)} data-testid="btn-delete-rule-cancel">Cancel</Button>
            <Button
              variant="destructive"
              onClick={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
              disabled={deleteMutation.isPending && deleteMutation.variables === deleteTarget?.id}
              data-testid="btn-delete-rule-confirm"
            >
              {deleteMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
              Delete rule
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Backtest result viewer — how many alerts this rule would have
          produced over the chosen window, the span the replay actually
          covered, the simulated firings and a tuning recommendation. */}
      <Dialog open={backtestOpen} onOpenChange={setBacktestOpen}>
        <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              Backtest — {backtestResult?.ruleName ?? ""}
            </DialogTitle>
          </DialogHeader>
          {backtestResult && (
            <div className="space-y-3 text-sm">
              {backtestResult.truncated && (
                <div className="rounded border-l-4 border-amber-500 bg-amber-500/10 p-2 text-xs" data-testid="backtest-truncated">
                  <AlertTriangle className="inline h-3.5 w-3.5 mr-1 text-amber-600" />
                  Stopped early: {backtestResult.totalEvents?.toLocaleString?.() ?? backtestResult.totalEvents} events were replayed
                  {backtestResult.truncatedBy === "time" ? " before the replay's time budget ran out"
                    : backtestResult.truncatedBy === "matches" ? " and so many matched that reading further could not change the answer"
                    : " before the event ceiling was reached"},
                  so this covers {formatDateTime(backtestResult.coveredFrom)} → {formatDateTime(backtestResult.coveredTo)}
                  {" "}({backtestResult.coveredDays} of the {backtestResult.period} requested). Per-day figures use the covered span.
                </div>
              )}
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground" data-testid="backtest-covered-span">
                <span>
                  Covered {formatDateTime(backtestResult.coveredFrom)} → {formatDateTime(backtestResult.coveredTo)} ({backtestResult.coveredDays} day{backtestResult.coveredDays === 1 ? "" : "s"})
                  {" · "}threshold {backtestResult.threshold} in {backtestResult.timeWindowMinutes}m
                  {backtestResult.groupBy ? ` per ${backtestResult.groupBy}` : ""}
                  {backtestResult.uniqueField ? ` across distinct ${backtestResult.uniqueField}` : ""}
                </span>
                <span className="ml-auto flex items-center gap-1">
                  Re-run over
                  <Select
                    value={String(backtestDays)}
                    onValueChange={(v) => {
                      const days = Number(v);
                      setBacktestDays(days);
                      if (lastBacktestTarget) backtestMutation.mutate({ ...lastBacktestTarget, days });
                    }}
                  >
                    <SelectTrigger className="h-7 w-24 text-xs" data-testid="select-backtest-rerun-days">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {BACKTEST_WINDOWS.map((d) => (
                        <SelectItem key={d} value={String(d)}>{d === 1 ? "1 day" : `${d} days`}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {backtestMutation.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                </span>
              </div>
              <div className="grid grid-cols-4 gap-2 text-xs">
                <div className="rounded border p-2 text-center">
                  <div className="text-muted-foreground">Period</div>
                  <div className="font-medium">{backtestResult.period}</div>
                </div>
                <div className="rounded border p-2 text-center">
                  <div className="text-muted-foreground">Events scanned</div>
                  <div className="font-medium">{backtestResult.totalEvents?.toLocaleString?.() ?? backtestResult.totalEvents}</div>
                </div>
                <div className="rounded border p-2 text-center">
                  <div className="text-muted-foreground">Matching</div>
                  <div className="font-medium text-purple-500">{backtestResult.matchingEvents?.toLocaleString?.() ?? backtestResult.matchingEvents} ({backtestResult.matchRate})</div>
                </div>
                <div className="rounded border p-2 text-center">
                  <div className="text-muted-foreground">Would have fired</div>
                  <div className="font-medium text-orange-500">{backtestResult.wouldHaveFired?.toLocaleString?.() ?? backtestResult.wouldHaveFired}</div>
                </div>
              </div>
              {backtestResult.recommendation && (
                <div className="rounded border-l-4 border-blue-500 bg-blue-500/10 p-2 text-xs">
                  💡 {backtestResult.recommendation}
                </div>
              )}
              {backtestResult.groupByOptions?.length > 1 && (
                <div data-testid="backtest-groupby-options">
                  <div className="text-xs font-medium text-muted-foreground mb-1">
                    Counting per… — the same {backtestResult.matchingEvents?.toLocaleString?.()} matches replayed each way
                  </div>
                  <div className="flex flex-wrap gap-2 text-xs">
                    {backtestResult.groupByOptions.map((o: any) => (
                      <div key={o.field ?? "none"} className={`rounded border px-2 py-1 flex items-center gap-2 ${o.current ? "border-primary bg-primary/5" : ""}`} data-testid={`backtest-groupby-${o.field ?? "none"}`}>
                        <span>{o.field ? <>per <span className="font-mono">{o.field}</span></> : "all together"}</span>
                        <span className="font-medium">{formatNumber(o.firings)} firing{o.firings === 1 ? "" : "s"}</span>
                        {o.current ? <span className="text-muted-foreground">as written</span> : backtestIsOfEditor && (
                          <Button size="sm" variant="ghost" className="h-5 px-1 text-xs" disabled={backtestMutation.isPending}
                            data-testid={`btn-backtest-use-groupby-${o.field ?? "none"}`}
                            onClick={() => retuneFromBacktest((rl) => ({ ...rl, groupBy: o.field }))}>Use</Button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {backtestResult.matchBreakdown?.length > 0 && (
                <div data-testid="backtest-breakdown">
                  <div className="text-xs font-medium text-muted-foreground mb-1">
                    What the matches have in common{backtestIsOfEditor ? " — exclude a value to tune it out and replay" : ""}
                  </div>
                  <div className="space-y-1 text-xs">
                    {backtestResult.matchBreakdown.map((b: any) => (
                      <div key={b.field} className="rounded border px-2 py-1" data-testid={`backtest-breakdown-${b.field}`}>
                        <span className="font-mono">{b.field}</span>
                        <span className="text-muted-foreground"> — {formatNumber(b.distinct)} distinct{b.present < backtestResult.matchingEvents ? `, on ${formatNumber(b.present)} of the matches` : ""}</span>
                        <div className="mt-1 flex flex-wrap gap-1">
                          {b.top.map((t: any) => (
                            <span key={t.value} className="inline-flex items-center gap-1 rounded bg-muted px-1.5 py-0.5">
                              <span className="font-mono break-all">{t.value}</span>
                              <span className="text-muted-foreground">{t.pct}% ({formatNumber(t.count)})</span>
                              {backtestIsOfEditor && (
                                <Button size="sm" variant="ghost" className="h-5 px-1 text-xs" disabled={backtestMutation.isPending}
                                  data-testid={`btn-backtest-exclude-${b.field}-${t.value}`}
                                  title={`Add "${b.field} ≠ ${t.value}" to the rule and replay`}
                                  onClick={() => excludeFromBacktest(b.field, t.value)}>Exclude</Button>
                              )}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {backtestResult.firings?.length > 0 && (
                <div data-testid="backtest-firings">
                  <div className="text-xs font-medium text-muted-foreground mb-1">
                    Simulated firings (first {Math.min(backtestResult.firings.length, 20)} of {backtestResult.wouldHaveFired})
                  </div>
                  <div className="space-y-1 max-h-40 overflow-y-auto text-xs">
                    {backtestResult.firings.map((f: any, i: number) => (
                      <div key={i} className="rounded border px-2 py-1 flex items-center gap-3">
                        <span className="font-mono">{formatDateTime(f.at)}</span>
                        {f.groupValue && <span className="text-muted-foreground">group <span className="font-mono text-foreground">{f.groupValue}</span></span>}
                        <span className="ml-auto text-muted-foreground">{f.count} in window</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {backtestResult.sampleMatches?.length > 0 && (
                <div>
                  <div className="text-xs font-medium text-muted-foreground mb-1">Sample matches</div>
                  <div className="space-y-1 max-h-72 overflow-y-auto">
                    {backtestResult.sampleMatches.map((m: any, i: number) => (
                      <div key={i} className="rounded border p-2 text-xs">
                        <div className="text-muted-foreground">{m.timestamp} · {m.source}</div>
                        <div className="font-mono">{m.message}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </DialogContent>
      </Dialog>
      <ContentPackDialog open={packOpen} onOpenChange={setPackOpen} />
    </div>
    </RoleGuard>
  );
}
