import { useState, useEffect, useMemo } from "react";
import { Link, useLocation } from "wouter";
import { RULE_DRAFT_STORAGE_KEY, draftFromDetectionRule } from "@shared/ruleDraft";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { AiDraftButton } from "@/components/AiDraftButton";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import {
  Plus, Search, Target, Trash2, Edit, RefreshCw, Loader2, Shield, AlertTriangle,
  CheckCircle, XCircle, Eye, FlaskConical, ShieldCheck, Radar, Filter, Database,
  ChevronDown, ChevronUp,
} from "lucide-react";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { RoleGuard } from "@/components/RoleGuard";
import { formatDateTime } from "@/lib/clock";

interface DetectionRule {
  id: string;
  tenantId: string;
  name: string;
  description?: string;
  category: string;
  severity: string;
  ruleLogic?: any;
  ruleType: string;
  dataSource?: string[];
  matchPattern?: string;
  threshold?: any;
  timeWindow?: number;
  mitreAttackIds?: string[];
  isEnabled: boolean;
  falsePositiveRate?: number;
  confidence?: number;
  autoCreateOffense?: boolean;
  createdBy?: string;
  lastTriggered?: string;
  triggerCount?: number;
  createdAt?: string;
}

const CATEGORIES = [
  { value: "malware",            label: "Malware" },
  { value: "intrusion",          label: "Intrusion" },
  { value: "data_exfiltration",  label: "Data Exfiltration" },
  { value: "policy_violation",   label: "Policy Violation" },
  { value: "anomaly",            label: "Anomaly" },
  { value: "custom",             label: "Custom" },
];

const RULE_TYPES = [
  { value: "signature",    label: "Signature" },
  { value: "behavioral",   label: "Behavioral" },
  { value: "statistical",  label: "Statistical" },
  { value: "ml",           label: "Machine Learning" },
  { value: "correlation",  label: "Correlation" },
  { value: "regex",        label: "Regex" },
];

const SEVERITIES = ["critical", "high", "medium", "low"];

const DATA_SOURCES = [
  "windows_event_log", "syslog", "firewall", "endpoint", "network", "cloud",
  "email", "dns", "proxy", "authentication", "edr", "xdr", "ids_ips",
];

const severityColors: Record<string, string> = {
  critical:      "bg-red-500 text-zinc-50",
  high:          "bg-orange-500 text-zinc-50",
  medium:        "bg-yellow-500 text-black",
  low:           "bg-blue-500 text-zinc-50",
  informational: "bg-muted text-foreground",
};

const categoryIcons: Record<string, React.ComponentType<{ className?: string }>> = {
  malware:           ShieldCheck,
  intrusion:         Radar,
  data_exfiltration: Database,
  policy_violation:  AlertTriangle,
  anomaly:           Filter,
  custom:            Shield,
};

// Real-world sample logs for testing
const SAMPLE_LOGS: Record<string, string> = {
  malware: [
    "EventID=4688 NewProcessName=C:\\Windows\\Temp\\malware.exe CommandLine=malware.exe --silent SubjectUserName=jdoe",
    "alert ransomware detected files encrypted C:\\Users\\Public wannacry ransom note",
    "process mimikatz.exe spawned by cmd.exe user=administrator hash=abc123",
  ].join("\n"),
  intrusion: [
    "EventID=4625 TargetUserName=administrator FailureReason=bad_password IpAddress=203.0.113.45 LogonType=3",
    "Failed password for root from 192.168.1.100 port 22 ssh2",
    "EventID=4624 LogonType=10 TargetUserName=svcaccount IpAddress=10.10.10.5",
  ].join("\n"),
  data_exfiltration: [
    "traffic bytes_out=52428800 dest_ip=185.220.101.42 dest_port=443 action=allow user=jsmith",
    "EventID=4663 ObjectName=C:\\Finance\\payroll.xlsx AccessMask=0x2 SubjectUserName=contractor",
    "smtp from=internal@corp.com to=personal@gmail.com attachment_size=25600000",
  ].join("\n"),
  policy_violation: [
    "EventID=4732 MemberName=jdoe GroupName=Administrators SubjectUserName=helpdesk",
    "usb_insert device=USB_Kingston serial=ABC123 user=contractor hostname=ws-01",
    "EventID=4624 LogonType=2 TargetUserName=admin IpAddress=192.168.1.50 Workstation=USER-PC",
  ].join("\n"),
  anomaly: [
    "auth user=svcaccount srcip=10.0.0.1 country=CN time=03:14:22 result=success",
    "traffic bytes_out=104857600 dst=185.199.108.153 dst_port=443 proto=tcp time=02:30:00",
    "login user=jdoe srcip=203.0.113.99 country=RU time=00:05:11 result=success",
  ].join("\n"),
  custom: [
    "EventID=4625 TargetUserName=administrator FailureReason=bad_password IpAddress=10.0.0.1",
    "action=deny src=192.168.1.100 dst=8.8.8.8 proto=tcp dport=22",
    "process=cmd.exe parent=winword.exe user=user1 cmdline=\"powershell -enc JABz\"",
  ].join("\n"),
};

function PatternTester({ pattern, category }: { pattern: string; category: string }) {
  const [input, setInput] = useState(SAMPLE_LOGS[category] ?? "");
  const [tested, setTested] = useState(false);

  // Reset result when pattern changes so stale results don't mislead
  useEffect(() => { setTested(false); }, [pattern]);

  let regex: RegExp | null = null;
  try { regex = new RegExp(pattern, "i"); } catch { /* invalid */ }

  const results = tested
    ? input.split("\n").filter(Boolean).map(line => ({
        line,
        match: regex ? regex.test(line) : false,
      }))
    : [];

  return (
    <div className="space-y-3 mt-4 border-t pt-4">
      <Label className="text-sm font-medium">Test Pattern</Label>
      {!regex && pattern && (
        <p className="text-xs text-red-500">Invalid regex pattern</p>
      )}
      <Textarea
        value={input}
        onChange={e => { setInput(e.target.value); setTested(false); }}
        placeholder="Paste log lines to test..."
        className="font-mono text-xs"
        rows={5}
      />
      <Button size="sm" variant="outline" onClick={() => setTested(true)} disabled={!regex}>
        <FlaskConical className="h-4 w-4 mr-2" />
        Test Pattern
      </Button>
      {tested && results.length > 0 && (
        <div className="space-y-1">
          {results.map((r, i) => (
            <div key={`${r.line ?? i}-${r.match}`} className={`flex items-start gap-2 text-xs p-2 rounded font-mono ${
              r.match ? "bg-green-50 dark:bg-green-900/20 text-green-800 dark:text-green-300"
                      : "bg-muted text-muted-foreground"
            }`}>
              {r.match
                ? <CheckCircle className="h-3 w-3 mt-0.5 text-green-500 shrink-0" />
                : <XCircle className="h-3 w-3 mt-0.5 text-muted-foreground shrink-0" />}
              <span className="truncate">{r.line}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

const defaultForm = () => ({
  name: "",
  description: "",
  category: "intrusion",
  severity: "high",
  ruleType: "signature",
  dataSource: [] as string[],
  matchPattern: "",
  timeWindow: 300,
  threshold: { count: 1 },
  mitreAttackIds: "",
  isEnabled: true,
  confidence: 80,
  autoCreateOffense: true,
  ruleLogic: {
    conditions: [{ field: "message", operator: "contains", value: "" }],
  },
});

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function DetectionRules({ embedded = false }: { embedded?: boolean } = {}) {
  const [searchQuery, setSearchQuery] = useState("");
  const [filterCategory, setFilterCategory] = useState<string>("all");
  const [filterSeverity, setFilterSeverity] = useState<string>("all");
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [selectedRule, setSelectedRule] = useState<DetectionRule | null>(null);
  const [testingRule, setTestingRule] = useState<DetectionRule | null>(null);
  const [expandedRule, setExpandedRule] = useState<string | null>(null);
  const [formData, setFormData] = useState(defaultForm());
  const [testLogLine, setTestLogLine] = useState("");
  const [testMatchResult, setTestMatchResult] = useState<any>(null);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const testMatchMutation = useMutation({
    mutationFn: (data: { conditions: any[]; logLine: string }) =>
      apiJson("/api/siem/detection-rules/test-match", "POST", data),
    onSuccess: (result: any) => {
      setTestMatchResult(result);
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to test rule match.", variant: "destructive" });
    },
  });

  const { data: rules = [], isLoading, isError: rulesError } = useQuery<DetectionRule[]>({
    queryKey: ["/api/detection-rules"],
    select: (data: any) => (Array.isArray(data) ? data : []),
  });

  const createMutation = useMutation({
    mutationFn: (data: any) => {
      const mitreIds = typeof data.mitreAttackIds === "string"
        ? data.mitreAttackIds.split(",").map((s: string) => s.trim()).filter(Boolean)
        : data.mitreAttackIds ?? [];
      return apiJson("/api/detection-rules", "POST", {
        ...data,
        mitreAttackIds: mitreIds,
        dataSource: data.dataSource ?? [],
        threshold: data.threshold ?? { count: 1 },
        ruleLogic: data.ruleLogic ?? { conditions: [] },
        confidence: data.confidence != null ? String(data.confidence) : undefined,
      });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/detection-rules"] });
      toast({ title: "Rule created", description: "Detection rule has been created." });
      setIsCreateOpen(false);
      setFormData(defaultForm());
    },
    onError: (e: any) => {
      toast({ title: "Error", description: e?.message || "Failed to create rule.", variant: "destructive" });
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: any }) => {
      const mitreIds = typeof data.mitreAttackIds === "string"
        ? data.mitreAttackIds.split(",").map((s: string) => s.trim()).filter(Boolean)
        : data.mitreAttackIds ?? [];
      return apiJson(`/api/detection-rules/${id}`, "PATCH", {
        ...data,
        mitreAttackIds: mitreIds,
        confidence: data.confidence != null ? String(data.confidence) : undefined,
      });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/detection-rules"] });
      toast({ title: "Rule updated", description: "Detection rule has been updated." });
      // Close the dialog the way the create path does. Clearing selectedRule alone
      // left it OPEN with the edited fields, retitled "Create Detection Rule" and its
      // button "Create Rule" — a second submit inserted a duplicate rule.
      setSelectedRule(null);
      setIsCreateOpen(false);
      setFormData(defaultForm());
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to update rule.", variant: "destructive" });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/detection-rules/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/detection-rules"] });
      toast({ title: "Rule deleted" });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to delete rule.", variant: "destructive" });
    },
  });

  // The one thing a row here can DO: open in the live rule editor
  // (Correlation Rules), where it is tested and saved into the store the
  // pipeline compiles. This replaced an enable switch that changed a flag
  // nothing reads.
  const [, setLocation] = useLocation();
  const openInRuleBuilder = (rule: DetectionRule) => {
    try { sessionStorage.setItem(RULE_DRAFT_STORAGE_KEY, JSON.stringify(draftFromDetectionRule(rule))); }
    catch { toast({ title: "Could not hand the draft over", description: "Browser storage is unavailable; the editor will open empty.", variant: "destructive" }); }
    setLocation("/correlation-rules?draft=1");
  };

  // Memoized: the server returns up to 1,000 rules and this used to re-filter
  // (three toLowerCase().includes() per rule) in the render body on EVERY
  // render — including each search keystroke and each row expand/collapse.
  const filteredRules = useMemo(() => {
    const q = searchQuery.toLowerCase();
    return rules.filter((r: DetectionRule) => {
      const matchSearch =
        r.name.toLowerCase().includes(q) ||
        (r.description ?? "").toLowerCase().includes(q) ||
        (r.matchPattern ?? "").toLowerCase().includes(q);
      const matchCat = filterCategory === "all" || r.category === filterCategory;
      const matchSev = filterSeverity === "all" || r.severity === filterSeverity;
      return matchSearch && matchCat && matchSev;
    });
  }, [rules, searchQuery, filterCategory, filterSeverity]);

  // Render cap (same pattern as MAX_RENDERED_IOCS in ioc-management.tsx): each
  // row is a Collapsible with a Switch, buttons and badges — reconciling 1,000
  // of them per keystroke is what made this page lag. Filtering still covers
  // the full set; only the DOM is capped.
  const MAX_RENDERED_RULES = 100;
  const visibleRules = useMemo(() => filteredRules.slice(0, MAX_RENDERED_RULES), [filteredRules]);

  const { totalRules, activeRules, critHighRules } = useMemo(() => ({
    totalRules: rules.length,
    activeRules: rules.filter(r => r.isEnabled).length,
    critHighRules: rules.filter(r => r.severity === "critical" || r.severity === "high").length,
  }), [rules]);

  function openEdit(rule: DetectionRule) {
    setSelectedRule(rule);
    setFormData({
      name: rule.name,
      description: rule.description ?? "",
      category: rule.category,
      severity: rule.severity,
      ruleType: rule.ruleType,
      dataSource: rule.dataSource ?? [],
      matchPattern: rule.matchPattern ?? "",
      timeWindow: rule.timeWindow ?? 300,
      threshold: rule.threshold ?? { count: 1 },
      mitreAttackIds: (rule.mitreAttackIds ?? []).join(", "),
      isEnabled: rule.isEnabled,
      confidence: rule.confidence ?? 80,
      autoCreateOffense: rule.autoCreateOffense ?? true,
      ruleLogic: rule.ruleLogic ?? { conditions: [{ field: "message", operator: "contains", value: "" }] },
    });
  }

  function RuleForm({ onSubmit, loading }: { onSubmit: (data: any) => void; loading: boolean }) {
    const toggleDataSource = (ds: string) => {
      setFormData(prev => ({
        ...prev,
        dataSource: prev.dataSource.includes(ds)
          ? prev.dataSource.filter(s => s !== ds)
          : [...prev.dataSource, ds],
      }));
    };

    return (
      <div className="space-y-4 max-h-[70vh] overflow-y-auto pr-1">
        <div className="grid grid-cols-2 gap-4">
          <div className="col-span-2 space-y-1">
            <Label>Rule Name *</Label>
            <Input
              value={formData.name}
              onChange={e => setFormData(p => ({ ...p, name: e.target.value }))}
              placeholder="e.g. Brute Force SSH Login Attempt"
            />
          </div>

          <div className="col-span-2 space-y-1">
            <Label>Description</Label>
            <Textarea
              value={formData.description}
              onChange={e => setFormData(p => ({ ...p, description: e.target.value }))}
              placeholder="What does this rule detect and why?"
              rows={2}
            />
          </div>

          <div className="space-y-1">
            <Label>Category *</Label>
            <Select value={formData.category} onValueChange={v => setFormData(p => ({ ...p, category: v }))}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                {CATEGORIES.map(c => <SelectItem key={c.value} value={c.value}>{c.label}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <Label>Severity *</Label>
            <Select value={formData.severity} onValueChange={v => setFormData(p => ({ ...p, severity: v }))}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                {SEVERITIES.map(s => <SelectItem key={s} value={s} className="capitalize">{s}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <Label>Rule Type *</Label>
            <Select value={formData.ruleType} onValueChange={v => setFormData(p => ({ ...p, ruleType: v }))}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                {RULE_TYPES.map(t => <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <Label>Time Window (seconds)</Label>
            <NumberInput
              min={1}
              value={formData.timeWindow}
              onValueChange={v => setFormData(p => ({ ...p, timeWindow: v }))}
              fallback={300}
            />
          </div>

          <div className="col-span-2 space-y-1">
            <Label>Match Pattern (Regex)</Label>
            <Input
              value={formData.matchPattern}
              onChange={e => setFormData(p => ({ ...p, matchPattern: e.target.value }))}
              placeholder="e.g. (EventID=4625|Failed password|authentication failure)"
              className="font-mono text-sm"
            />
            <p className="text-xs text-muted-foreground">Case-insensitive regex matched against raw log message</p>
          </div>

          {formData.matchPattern && (
            <div className="col-span-2">
              <PatternTester pattern={formData.matchPattern} category={formData.category} />
            </div>
          )}

          <div className="col-span-2 space-y-1">
            <Label>MITRE ATT&CK IDs (comma-separated)</Label>
            <Input
              value={formData.mitreAttackIds}
              onChange={e => setFormData(p => ({ ...p, mitreAttackIds: e.target.value }))}
              placeholder="e.g. T1110, T1110.001, T1078"
            />
          </div>

          <div className="col-span-2 space-y-1">
            <Label>Data Sources</Label>
            <div className="flex flex-wrap gap-2">
              {DATA_SOURCES.map(ds => (
                <Badge
                  key={ds}
                  variant={formData.dataSource.includes(ds) ? "default" : "outline"}
                  className="cursor-pointer text-xs"
                  onClick={() => toggleDataSource(ds)}
                >
                  {ds.replace(/_/g, " ")}
                </Badge>
              ))}
            </div>
          </div>

          <div className="space-y-1">
            <Label>Confidence Score (%)</Label>
            <NumberInput
              min={0}
              max={100}
              value={formData.confidence}
              onValueChange={v => setFormData(p => ({ ...p, confidence: v }))}
              fallback={80}
            />
          </div>

          <div className="flex items-center justify-between">
            <div className="space-y-1">
              <Label>Auto-Create Offense</Label>
              <p className="text-xs text-muted-foreground">
                This flag is stored and never acted on — no engine evaluates these rules, so nothing triggers and no offense is created.
              </p>
            </div>
            <Switch
              checked={formData.autoCreateOffense}
              onCheckedChange={v => setFormData(p => ({ ...p, autoCreateOffense: v }))}
            />
          </div>

          <div className="flex items-center justify-between col-span-2">
            <Label>Enabled</Label>
            <Switch
              checked={formData.isEnabled}
              onCheckedChange={v => setFormData(p => ({ ...p, isEnabled: v }))}
            />
          </div>
        </div>

        <DialogFooter>
          <Button
            onClick={() => onSubmit(formData)}
            disabled={loading || !formData.name}
          >
            {loading && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
            {selectedRule ? "Update Rule" : "Create Rule"}
          </Button>
        </DialogFooter>
      </div>
    );
  }

  return (
    <RoleGuard minimum="content_developer" fallback="page">
      <div>
        {!embedded && <SIEMNavigation title="Detection Rules" icon={Shield} />}

        <PageContainer wide>
          {/* Header */}
          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="text-2xl font-semibold text-foreground">Detection Rules</h1>
              <p className="text-sm text-muted-foreground">
                Drafts and templates. Open one in the rule builder to make it a live rule.
              </p>
            </div>
            <div className="flex gap-2">
              <Button variant="outline" onClick={() => queryClient.invalidateQueries({ queryKey: ["/api/detection-rules"] })}>
                <RefreshCw className="h-4 w-4 mr-2" />
                Refresh
              </Button>
              {/* A draft saved here detects nothing, so the page's main button no
                  longer makes one: it goes to the editor whose rules run. */}
                <AiDraftButton kind="detection_rule" what="detection rule"
                  example="More than 10 failed logins for one user from the same source IP within five minutes"
                  onApply={(d) => { setSelectedRule(null); setFormData({ ...defaultForm(), ...d } as ReturnType<typeof defaultForm>); setIsCreateOpen(true); }} />
              <Button onClick={() => setLocation("/correlation-rules?new=1")} data-testid="button-create-live-rule">
                <Plus className="h-4 w-4 mr-2" />
                Create a live rule
              </Button>
            </div>
          </div>

          {/* What this table IS. No engine evaluates detection_rules against
              events: the realtime pipeline compiles correlation_rules, endpoint
              pre-detection uses agent_detection_rules, and the only other reader
              is the stateless test-match route (server/routes.ts,
              seedDefaultDetectionRules). An operator reading "Active Rules: 6"
              here used to conclude the platform was detecting six things. */}
          <div
            className="mb-6 flex items-start gap-3 rounded-lg border border-amber-500/50 bg-amber-500/10 p-4"
            role="status"
            data-testid="banner-detection-rules-not-evaluated"
          >
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" />
            <div className="text-sm">
              <p className="font-medium text-foreground">
                Rules on this page are not evaluated by the detection pipeline.
              </p>
              <p className="text-muted-foreground">
                This is an authoring table: no engine matches these rules against events, "Active" here means only that the row is
                marked enabled, and the seeded <span className="font-mono">[Sample]</span> rows are examples. Live detection is authored on{" "}
                <Link href="/correlation-rules" className="font-medium text-primary underline-offset-2 hover:underline" data-testid="link-banner-correlation-rules">
                  Correlation Rules
                </Link>
                , which the realtime engine compiles and fires.{" "}
                <span className="text-foreground">Use in rule builder</span> on any row opens it there, ready to test and save as a live rule.
              </p>
            </div>
          </div>

          {/* Stats */}
          <div className="grid grid-cols-3 gap-4 mb-6">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Total Rules</p>
                    <p className="text-3xl font-bold text-blue-600">{totalRules}</p>
                  </div>
                  <Shield className="h-8 w-8 text-blue-500" />
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Marked enabled (not running)</p>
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
                    <p className="text-sm font-medium text-muted-foreground">Critical / High</p>
                    <p className="text-3xl font-bold text-orange-600">{critHighRules}</p>
                  </div>
                  <AlertTriangle className="h-8 w-8 text-orange-500" />
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Filters */}
          <Card className="mb-6">
            <CardContent className="pt-4">
              <div className="flex gap-3 flex-wrap">
                <div className="relative flex-1 min-w-48">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search rules, patterns..."
                    value={searchQuery}
                    onChange={e => setSearchQuery(e.target.value)}
                    className="pl-10"
                  />
                </div>
                <Select value={filterCategory} onValueChange={setFilterCategory}>
                  <SelectTrigger className="w-44">
                    <SelectValue placeholder="Category" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Categories</SelectItem>
                    {CATEGORIES.map(c => <SelectItem key={c.value} value={c.value}>{c.label}</SelectItem>)}
                  </SelectContent>
                </Select>
                <Select value={filterSeverity} onValueChange={setFilterSeverity}>
                  <SelectTrigger className="w-40">
                    <SelectValue placeholder="Severity" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Severities</SelectItem>
                    {SEVERITIES.map(s => <SelectItem key={s} value={s} className="capitalize">{s}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
            </CardContent>
          </Card>

          {/* Rules list */}
          <Card>
            <CardHeader>
              <CardTitle>Rules ({filteredRules.length})</CardTitle>
              <CardDescription>Signature and behavioral detection rules with pattern matching</CardDescription>
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
                </div>
              ) : rulesError ? (
                <div className="text-center py-12 text-red-500">
                  <p>Failed to load detection rules. Please refresh the page.</p>
                </div>
              ) : filteredRules.length === 0 ? (
                <div className="text-center py-12 text-muted-foreground">
                  <Shield className="h-12 w-12 mx-auto mb-4 text-muted-foreground" />
                  <p>No detection rules found</p>
                  <Button className="mt-4" onClick={() => { setSelectedRule(null); setFormData(defaultForm()); setIsCreateOpen(true); }}>
                    <Plus className="h-4 w-4 mr-2" />
                    Create First Rule
                  </Button>
                </div>
              ) : (
                <div className="space-y-2">
                  {filteredRules.length > MAX_RENDERED_RULES && (
                    <p className="text-xs text-muted-foreground" data-testid="text-rules-render-cap">
                      Showing first {MAX_RENDERED_RULES} of {filteredRules.length} matching rules — refine the search to narrow down.
                    </p>
                  )}
                  {visibleRules.map((rule: DetectionRule) => {
                    const CategoryIcon = categoryIcons[rule.category] ?? Shield;
                    const isExpanded = expandedRule === rule.id;
                    return (
                      <Collapsible
                        key={rule.id}
                        open={isExpanded}
                        onOpenChange={open => setExpandedRule(open ? rule.id : null)}
                      >
                        <div className="border rounded-lg">
                          <div className="flex items-start gap-3 p-4">
                            <CategoryIcon className="h-5 w-5 text-muted-foreground mt-0.5 shrink-0" />
                            <div className="flex-1 min-w-0">
                              <div className="flex items-center gap-2 flex-wrap mb-1">
                                <span className="font-medium text-foreground">{rule.name}</span>
                                <Badge className={severityColors[rule.severity]}>{rule.severity}</Badge>
                                <Badge variant="outline">{rule.category.replace(/_/g, " ")}</Badge>
                                <Badge variant="secondary">{rule.ruleType}</Badge>
                                {!rule.isEnabled && <Badge variant="secondary" className="bg-muted">Disabled</Badge>}
                              </div>
                              {rule.description && (
                                <p className="text-sm text-muted-foreground dark:text-muted-foreground mb-2 truncate">{rule.description}</p>
                              )}
                              <div className="flex items-center gap-4 text-xs text-muted-foreground flex-wrap">
                                {rule.matchPattern && (
                                  <span className="font-mono bg-muted px-1.5 py-0.5 rounded truncate max-w-48">
                                    {rule.matchPattern}
                                  </span>
                                )}
                                {rule.mitreAttackIds && rule.mitreAttackIds.length > 0 && (
                                  <span className="flex items-center gap-1">
                                    <Target className="h-3 w-3" />
                                    {rule.mitreAttackIds.join(", ")}
                                  </span>
                                )}
                                {rule.triggerCount != null && <span>Triggers: {rule.triggerCount}</span>}
                                {rule.confidence != null && <span>Confidence: {rule.confidence}%</span>}
                              </div>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={e => { e.stopPropagation(); openInRuleBuilder(rule); }}
                                data-testid={`button-use-in-rule-builder-${rule.id}`}
                              >
                                Use in rule builder
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                onClick={e => { e.stopPropagation(); setTestingRule(rule); }}
                                title="Test rule"
                              >
                                <FlaskConical className="h-4 w-4" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                onClick={e => { e.stopPropagation(); openEdit(rule); setIsCreateOpen(true); }}
                                title="Edit rule"
                              >
                                <Edit className="h-4 w-4" />
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                onClick={e => {
                                  e.stopPropagation();
                                  if (confirm(`Delete rule "${rule.name}"?`)) deleteMutation.mutate(rule.id);
                                }}
                                title="Delete rule"
                                className="text-red-500 hover:text-red-700"
                              >
                                <Trash2 className="h-4 w-4" />
                              </Button>
                              <CollapsibleTrigger asChild>
                                <Button variant="ghost" size="icon" aria-expanded={isExpanded} aria-label={isExpanded ? `Collapse ${rule.name}` : `Expand ${rule.name}`} title={isExpanded ? "Collapse" : "Expand"}>
                                  {isExpanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                                </Button>
                              </CollapsibleTrigger>
                            </div>
                          </div>

                          <CollapsibleContent>
                            <div className="border-t px-4 pb-4 pt-3 grid grid-cols-2 gap-3 text-sm">
                              <div>
                                <p className="text-xs font-medium text-muted-foreground mb-1">Data Sources</p>
                                <div className="flex flex-wrap gap-1">
                                  {rule.dataSource && rule.dataSource.length > 0
                                    ? rule.dataSource.map(ds => (
                                        <Badge key={ds} variant="outline" className="text-xs">{ds.replace(/_/g, " ")}</Badge>
                                      ))
                                    : <span className="text-muted-foreground">Any</span>}
                                </div>
                              </div>
                              <div>
                                <p className="text-xs font-medium text-muted-foreground mb-1">Time Window</p>
                                <p>{rule.timeWindow ? `${rule.timeWindow}s (${Math.round(rule.timeWindow / 60)}m)` : "N/A"}</p>
                              </div>
                              <div>
                                <p className="text-xs font-medium text-muted-foreground mb-1">Auto-Create Offense</p>
                                <p>{rule.autoCreateOffense ? "Yes" : "No"}</p>
                              </div>
                              <div>
                                <p className="text-xs font-medium text-muted-foreground mb-1">Last Triggered</p>
                                <p>{formatDateTime(rule.lastTriggered, "Never")}</p>
                              </div>
                              {rule.matchPattern && (
                                <div className="col-span-2">
                                  <p className="text-xs font-medium text-muted-foreground mb-1">Match Pattern</p>
                                  <code className="block font-mono text-xs bg-muted p-2 rounded break-all">
                                    {rule.matchPattern}
                                  </code>
                                </div>
                              )}
                            </div>
                          </CollapsibleContent>
                        </div>
                      </Collapsible>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>
        </PageContainer>

        {/* Create / Edit Dialog */}
        <Dialog open={isCreateOpen} onOpenChange={open => { setIsCreateOpen(open); if (!open) setSelectedRule(null); }}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle>{selectedRule ? "Edit Detection Rule" : "Create Detection Rule"}</DialogTitle>
            </DialogHeader>
            {/* Call RuleForm as a plain function, NOT <RuleForm/>. It's defined inside
                this component, so rendering it as an element gave it a fresh identity on
                every parent re-render (each keystroke → setFormData → re-render), which
                unmounted/remounted the whole form subtree and lost input focus after
                every character. Inlining its JSX (it uses no hooks of its own) keeps a
                stable tree. */}
            {RuleForm({
              onSubmit: data => {
                if (selectedRule) {
                  updateMutation.mutate({ id: selectedRule.id, data });
                } else {
                  createMutation.mutate(data);
                }
              },
              loading: createMutation.isPending || updateMutation.isPending,
            })}
          </DialogContent>
        </Dialog>

        {/* Pattern Tester Dialog */}
        <Dialog open={!!testingRule} onOpenChange={open => { if (!open) { setTestingRule(null); setTestMatchResult(null); setTestLogLine(""); } }}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <FlaskConical className="h-5 w-5" />
                Test: {testingRule?.name}
              </DialogTitle>
            </DialogHeader>
            {testingRule && (
              <div className="space-y-4">
                <div className="grid grid-cols-2 gap-3 text-sm">
                  <div>
                    <span className="text-muted-foreground">Category:</span>{" "}
                    <Badge variant="outline">{testingRule.category.replace(/_/g, " ")}</Badge>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Severity:</span>{" "}
                    <Badge className={severityColors[testingRule.severity]}>{testingRule.severity}</Badge>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Type:</span>{" "}
                    <Badge variant="secondary">{testingRule.ruleType}</Badge>
                  </div>
                  <div>
                    <span className="text-muted-foreground">MITRE:</span>{" "}
                    {testingRule.mitreAttackIds?.join(", ") || "N/A"}
                  </div>
                </div>

                {/* Server-side conditions tester */}
                {testingRule.ruleLogic?.conditions && (testingRule.ruleLogic.conditions as any[]).length > 0 && (
                  <div className="border rounded-lg p-4 space-y-3">
                    <p className="text-sm font-medium">Rule Conditions (server-side test)</p>
                    <div className="space-y-1">
                      {(testingRule.ruleLogic.conditions as any[]).map((c: any, i: number) => (
                        <div key={`cond-${i}-${c.field ?? ''}-${c.operator ?? ''}`} className="text-xs font-mono bg-muted px-2 py-1 rounded">
                          {c.field} {c.operator} &quot;{c.value}&quot;
                        </div>
                      ))}
                    </div>
                    <div className="space-y-2">
                      <Label className="text-sm">Paste a sample log line to test against conditions:</Label>
                      <Textarea
                        value={testLogLine}
                        onChange={e => { setTestLogLine(e.target.value); setTestMatchResult(null); }}
                        placeholder="EventID=4625 TargetUserName=admin FailureReason=bad_password IpAddress=10.0.0.1"
                        className="font-mono text-xs"
                        rows={3}
                      />
                      <Button
                        size="sm"
                        onClick={() => testMatchMutation.mutate({
                          conditions: testingRule.ruleLogic?.conditions ?? [],
                          logLine: testLogLine,
                        })}
                        disabled={!testLogLine.trim() || testMatchMutation.isPending}
                      >
                        {testMatchMutation.isPending
                          ? <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                          : <FlaskConical className="h-4 w-4 mr-2" />}
                        Test
                      </Button>
                    </div>
                    {testMatchResult && (
                      <div className={`rounded-lg p-3 ${testMatchResult.matched
                        ? "bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-700"
                        : "bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-700"}`}>
                        <div className="flex items-center gap-2 mb-2">
                          {testMatchResult.matched
                            ? <CheckCircle className="h-5 w-5 text-green-600" />
                            : <XCircle className="h-5 w-5 text-red-600" />}
                          <span className={`font-bold text-sm ${testMatchResult.matched ? "text-green-700 dark:text-green-300" : "text-red-700 dark:text-red-300"}`}>
                            {testMatchResult.matched ? "MATCH" : "NO MATCH"}
                          </span>
                        </div>
                        <p className="text-xs text-muted-foreground dark:text-muted-foreground mb-2">{testMatchResult.explanation}</p>
                        {testMatchResult.conditionResults && (
                          <div className="space-y-1">
                            {(testMatchResult.conditionResults as any[]).map((cr: any, i: number) => (
                              <div key={`cr-${i}-${cr.matched}`} className="flex items-center gap-2 text-xs">
                                {cr.matched
                                  ? <CheckCircle className="h-3 w-3 text-green-500 shrink-0" />
                                  : <XCircle className="h-3 w-3 text-red-500 shrink-0" />}
                                <span className="font-mono">{cr.description}</span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {/* Regex pattern tester (local, client-side) */}
                {testingRule.matchPattern ? (
                  <PatternTester pattern={testingRule.matchPattern} category={testingRule.category} />
                ) : !(testingRule.ruleLogic?.conditions as any[])?.length && (
                  <div className="border rounded-lg p-4 bg-yellow-50 dark:bg-yellow-900/20">
                    <p className="text-sm text-yellow-700 dark:text-yellow-300 flex items-center gap-2">
                      <AlertTriangle className="h-4 w-4 shrink-0" />
                      This rule has no match pattern. It may use behavioral or ML-based detection that runs
                      server-side in the real-time pipeline.
                    </p>
                  </div>
                )}
                <div className="border-t pt-4">
                  <p className="text-xs text-muted-foreground">
                    Sample logs are pre-loaded based on category. Paste additional logs to test against the pattern.
                  </p>
                </div>
              </div>
            )}
          </DialogContent>
        </Dialog>
      </div>
    </RoleGuard>
  );
}
