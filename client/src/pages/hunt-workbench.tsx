import { useState, useEffect, useCallback } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Separator } from "@/components/ui/separator";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import {
  Crosshair,
  Plus,
  Play,
  Trash2,
  Clock,
  Bell,
  BellOff,
  CheckCircle2,
  XCircle,
  Loader2,
  Tag,
  Activity,
  BarChart2,
  ChevronRight,
  Edit2,
  Save,
  Filter,
} from "lucide-react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
} from "recharts";
import { formatDate } from "@/lib/clock";

// ── Types ─────────────────────────────────────────────────────────────────────

interface SavedHunt {
  id: string;
  tenantId: string;
  name: string;
  description?: string | null;
  query: string;
  tags: string[];
  schedule?: string | null;
  alertOnResults: boolean;
  alertThreshold: number;
  createdBy?: string | null;
  createdAt: string;
  lastRunAt?: string | null;
  lastRunCount?: number | null;
  isActive: boolean;
}

interface HuntResult {
  id: string;
  huntId: string;
  tenantId: string;
  ranAt: string;
  resultCount: number;
  triggered: boolean;
  durationMs?: number | null;
  sampleResults?: string | null;
  /** The engine's refusal, when the run produced no result because the query did not run. */
  error?: string | null;
}

interface RunResponse {
  /** The query that ran — the saved one; the editor saves an edited query before asking for a run. */
  query?: string;
  resultCount: number;
  results: any[];
  durationMs: number;
  triggered: boolean;
  error?: string;
}

// ── Hunt templates (seeded on first load) ────────────────────────────────────

const HUNT_TEMPLATES = [
  {
    name: "Lateral Movement Detection",
    description: "Detect brute-force style lateral movement by counting authentication failures per source IP.",
    tags: ["lateral-movement", "ATT&CK"],
    query: "category:authentication failed | stats count by sourceIp | where count > 10",
  },
  {
    name: "Unusual Outbound Connections",
    description: "Find top destination IPs for outbound connections on high ports (potential C2 or exfiltration).",
    tags: ["exfiltration"],
    query: "category:network action:connect | where port > 1024 | stats count by destinationIp | sort -count | head 20",
  },
  {
    name: "Privileged Account Usage",
    description: "Track sudo and admin command executions, which may indicate privilege escalation.",
    tags: ["privilege-escalation"],
    query: "category:authentication level:warning | where message contains \"sudo\" OR message contains \"admin\"",
  },
  {
    name: "Malware Indicators",
    description: "Surface the most recent malware and virus detections across all sources.",
    tags: ["malware"],
    query: "category:malware OR category:virus | sort -timestamp | head 50",
  },
  {
    name: "After-Hours Access",
    description: "Identify authentication events occurring outside business hours (8pm-6am) — potential insider threat signal.",
    tags: ["insider-threat"],
    query: "category:authentication | stats count by sourceIp, hour(timestamp) | where hour > 20 OR hour < 6",
  },
];

// ── Helpers ───────────────────────────────────────────────────────────────────

function timeAgo(dateStr: string | null | undefined): string {
  if (!dateStr) return "Never";
  const d = new Date(dateStr);
  if (isNaN(d.getTime())) return "—";
  const diff = Date.now() - d.getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function scheduleLabel(s: string | null | undefined): string {
  if (!s) return "Manual";
  return { hourly: "Hourly", daily: "Daily", weekly: "Weekly" }[s] ?? s;
}

// ── Hunt Library Panel ────────────────────────────────────────────────────────

interface HuntLibraryProps {
  hunts: SavedHunt[];
  selected: SavedHunt | null;
  onSelect: (h: SavedHunt) => void;
  onNew: () => void;
  tagFilter: string;
  onTagFilter: (t: string) => void;
}

function HuntLibrary({ hunts, selected, onSelect, onNew, tagFilter, onTagFilter }: HuntLibraryProps) {
  const allTags = Array.from(new Set(hunts.flatMap((h) => h.tags ?? [])));

  const filtered = tagFilter
    ? hunts.filter((h) => (h.tags ?? []).includes(tagFilter))
    : hunts;

  return (
    <div className="flex flex-col h-full">
      {/* Header */}
      <div className="flex items-center justify-between px-3 py-2 border-b border-border">
        <span className="text-sm font-semibold text-foreground flex items-center gap-1.5">
          <Crosshair className="h-4 w-4 text-cyan-400" />
          Hunt Library
        </span>
        <Button size="sm" onClick={onNew} className="h-7 gap-1 bg-cyan-700 hover:bg-cyan-600 text-xs">
          <Plus className="h-3.5 w-3.5" /> New
        </Button>
      </div>

      {/* Tag filter chips */}
      {allTags.length > 0 && (
        <div className="flex flex-wrap gap-1 px-3 py-1.5 border-b border-border">
          <button
            onClick={() => onTagFilter("")}
            className={`text-xs px-2 py-0.5 rounded-full border transition-colors ${
              !tagFilter
                ? "bg-cyan-800 border-cyan-600 text-cyan-200"
                : "border-border text-muted-foreground hover:border-muted-foreground"
            }`}
          >
            All
          </button>
          {allTags.slice(0, 8).map((t) => (
            <button
              key={t}
              onClick={() => onTagFilter(t === tagFilter ? "" : t)}
              className={`text-xs px-2 py-0.5 rounded-full border transition-colors ${
                tagFilter === t
                  ? "bg-cyan-800 border-cyan-600 text-cyan-200"
                  : "border-border text-muted-foreground hover:border-muted-foreground"
              }`}
            >
              {t}
            </button>
          ))}
        </div>
      )}

      {/* List */}
      <div className="flex-1 overflow-y-auto">
        {filtered.length === 0 ? (
          <div className="px-4 py-8 text-center text-muted-foreground text-sm">
            No hunts yet. Click <strong>New</strong> to create one.
          </div>
        ) : (
          filtered.map((hunt) => {
            const isSelected = selected?.id === hunt.id;
            const didTrigger = (hunt.lastRunCount ?? 0) >= (hunt.alertThreshold ?? 1) && hunt.alertOnResults;
            return (
              <button
                key={hunt.id}
                onClick={() => onSelect(hunt)}
                className={`w-full text-left px-3 py-2.5 border-b border-border transition-colors ${
                  isSelected
                    ? "bg-cyan-900/40 border-l-2 border-l-cyan-400"
                    : "hover:bg-muted/50"
                }`}
              >
                <div className="flex items-start justify-between gap-1">
                  <span className="text-sm font-medium text-foreground leading-tight line-clamp-1">
                    {hunt.name}
                  </span>
                  {/* Triggered indicator */}
                  {hunt.lastRunAt && (
                    didTrigger ? (
                      <CheckCircle2 className="h-3.5 w-3.5 text-red-400 flex-shrink-0 mt-0.5" />
                    ) : (
                      <CheckCircle2 className="h-3.5 w-3.5 text-green-500 flex-shrink-0 mt-0.5" />
                    )
                  )}
                </div>
                <div className="flex items-center gap-2 mt-0.5">
                  <span className="text-xs text-muted-foreground">
                    {hunt.lastRunAt ? `${timeAgo(hunt.lastRunAt)}` : "Not run"}
                  </span>
                  {hunt.lastRunAt && (
                    <span className={`text-xs font-mono ${(hunt.lastRunCount ?? 0) > 0 ? "text-amber-400" : "text-muted-foreground"}`}>
                      {hunt.lastRunCount ?? 0} results
                    </span>
                  )}
                </div>
                {(hunt.tags ?? []).length > 0 && (
                  <div className="flex flex-wrap gap-0.5 mt-1">
                    {(hunt.tags ?? []).slice(0, 3).map((t) => (
                      <span key={t} className="text-[10px] px-1.5 py-0 rounded-full bg-muted text-muted-foreground">
                        {t}
                      </span>
                    ))}
                  </div>
                )}
              </button>
            );
          })
        )}
      </div>
    </div>
  );
}

// ── Editor Panel ──────────────────────────────────────────────────────────────

interface HuntEditorProps {
  hunt: SavedHunt | null;
  onSave: (data: Partial<SavedHunt>) => void;
  onDelete: (id: string) => void;
  /** Run the hunt; with `pending`, SAVE those edits first so what runs is what the editor shows. */
  onRun: (id: string, pending?: Partial<SavedHunt>) => void;
  isSaving: boolean;
  isRunning: boolean;
  runResult: RunResponse | null;
  runHistory: HuntResult[];
}

function HuntEditor({ hunt, onSave, onDelete, onRun, isSaving, isRunning, runResult, runHistory }: HuntEditorProps) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [query, setQuery] = useState("");
  const [tagsInput, setTagsInput] = useState("");
  const [schedule, setSchedule] = useState<string>("manual");
  const [alertOnResults, setAlertOnResults] = useState(false);
  const [alertThreshold, setAlertThreshold] = useState(1);
  const [isDirty, setIsDirty] = useState(false);
  const [runResultRows, setRunResultRows] = useState<any[]>([]);

  // Load hunt into form
  useEffect(() => {
    if (!hunt) {
      setName(""); setDescription(""); setQuery(""); setTagsInput("");
      setSchedule("manual"); setAlertOnResults(false); setAlertThreshold(1);
      setIsDirty(false); setRunResultRows([]);
      return;
    }
    setName(hunt.name);
    setDescription(hunt.description ?? "");
    setQuery(hunt.query);
    setTagsInput((hunt.tags ?? []).join(", "));
    setSchedule(hunt.schedule ?? "manual");
    setAlertOnResults(hunt.alertOnResults);
    setAlertThreshold(hunt.alertThreshold ?? 1);
    setIsDirty(false);
    setRunResultRows([]);
  }, [hunt?.id]);

  // When a new run comes in, update the rows
  useEffect(() => {
    if (runResult) {
      setRunResultRows(runResult.results ?? []);
    }
  }, [runResult]);

  if (!hunt) {
    return (
      <div className="flex flex-col items-center justify-center h-full text-muted-foreground gap-3">
        <Crosshair className="h-12 w-12 text-muted-foreground" />
        <p className="text-sm">Select a hunt from the library or create a new one.</p>
      </div>
    );
  }

  const tags = tagsInput.split(",").map((t) => t.trim()).filter(Boolean);

  const handleSave = () => {
    onSave({
      name, description, query, tags,
      schedule: schedule === "manual" ? null : schedule,
      alertOnResults, alertThreshold,
    });
    setIsDirty(false);
  };

  const markDirty = () => setIsDirty(true);

  // Build sparkline data from run history (most-recent-last for chart order)
  const sparkData = [...runHistory]
    .reverse()
    .map((r, i) => ({
      idx: i + 1,
      count: r.resultCount,
      label: formatDate(r.ranAt),
    }));

  // Determine columns from first result row
  const columns = runResultRows.length > 0
    ? Object.keys(runResultRows[0]).filter((k) => !["tenantId", "rawPayload", "normalizedPayload"].includes(k))
    : [];

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Top toolbar */}
      <div className="flex items-center gap-2 px-4 py-2 border-b border-border bg-muted/40 flex-shrink-0">
        <span className="text-sm font-semibold text-foreground flex-1 truncate">{hunt.name}</span>
        <Button
          size="sm"
          variant="outline"
          onClick={() => onDelete(hunt.id)}
          className="h-7 text-xs gap-1 border-red-700 text-red-400 hover:bg-red-900/30"
        >
          <Trash2 className="h-3.5 w-3.5" /> Delete
        </Button>
        <Button
          size="sm"
          variant="outline"
          onClick={handleSave}
          disabled={isSaving || !isDirty}
          className="h-7 text-xs gap-1"
        >
          {isSaving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
          Save
        </Button>
        <Button
          size="sm"
          onClick={() => {
            // Run Now used to send only the id, so the SAVED query ran while the
            // editor showed unsaved text — the result on screen belonged to a
            // query the analyst could no longer see. An edited hunt is saved
            // first (asked, never silently), then run.
            if (!isDirty) { onRun(hunt.id); return; }
            if (!confirm("The query has unsaved edits. Save them and run the saved hunt?")) return;
            onRun(hunt.id, {
              name, description, query, tags,
              schedule: schedule === "manual" ? null : schedule,
              alertOnResults, alertThreshold,
            });
            setIsDirty(false);
          }}
          disabled={isRunning || isSaving}
          className="h-7 text-xs gap-1 bg-cyan-700 hover:bg-cyan-600"
          title={isDirty ? "Saves the edited hunt, then runs it" : "Runs the saved hunt"}
        >
          {isRunning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
          {isDirty ? "Save & Run" : "Run Now"}
        </Button>
      </div>

      {/* Scrollable content */}
      <div className="flex-1 overflow-y-auto">
        <div className="p-4 space-y-4">
          {/* Name + Description */}
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label className="text-xs text-muted-foreground">Hunt Name</Label>
              <Input
                value={name}
                onChange={(e) => { setName(e.target.value); markDirty(); }}
                className="h-8 text-sm"
                placeholder="e.g. Lateral Movement Detection"
              />
            </div>
            <div className="space-y-1">
              <Label className="text-xs text-muted-foreground">Tags (comma-separated)</Label>
              <Input
                value={tagsInput}
                onChange={(e) => { setTagsInput(e.target.value); markDirty(); }}
                className="h-8 text-sm"
                placeholder="e.g. ATT&CK, lateral-movement"
              />
            </div>
          </div>

          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">Description</Label>
            <Input
              value={description}
              onChange={(e) => { setDescription(e.target.value); markDirty(); }}
              className="h-8 text-sm"
              placeholder="What does this hunt detect?"
            />
          </div>

          {/* ExQL Query */}
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground flex items-center gap-1">
              <Activity className="h-3 w-3" /> ExQL Query
            </Label>
            <Textarea
              value={query}
              onChange={(e) => { setQuery(e.target.value); markDirty(); }}
              className="text-sm font-mono min-h-[100px] resize-y"
              placeholder={`category:authentication failed | stats count by sourceIp | where count > 10`}
              spellCheck={false}
            />
          </div>

          {/* Schedule + Alert */}
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label className="text-xs text-muted-foreground flex items-center gap-1">
                <Clock className="h-3 w-3" /> Schedule
              </Label>
              <Select value={schedule} onValueChange={(v) => { setSchedule(v); markDirty(); }}>
                <SelectTrigger className="h-8 text-sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="manual">Manual only</SelectItem>
                  <SelectItem value="hourly">Hourly</SelectItem>
                  <SelectItem value="daily">Daily</SelectItem>
                  <SelectItem value="weekly">Weekly</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1">
              <Label className="text-xs text-muted-foreground flex items-center gap-1">
                <Bell className="h-3 w-3" /> Alert Settings
              </Label>
              <div className="flex items-center gap-2 h-8">
                <Switch
                  checked={alertOnResults}
                  onCheckedChange={(v) => { setAlertOnResults(v); markDirty(); }}
                  aria-label="Alert when results threshold met"
                />
                <span className="text-xs text-muted-foreground">Alert when results ≥</span>
                <NumberInput
                  min={1}
                  value={alertThreshold}
                  disabled={!alertOnResults}
                  onValueChange={(v) => { setAlertThreshold(v); markDirty(); }}
                  fallback={1}
                  className="h-7 w-16 text-sm text-center"
                  aria-label="Alert results threshold"
                />
              </div>
            </div>
          </div>

          <Separator className="border-border" />

          {/* Run result summary */}
          {runResult && (
            <div className={`rounded-md border p-3 text-sm ${
              runResult.error
                ? "border-red-700 bg-red-900/20"
                : runResult.triggered
                ? "border-red-600 bg-red-900/20"
                : "border-green-700 bg-green-900/20"
            }`}>
              <div className="flex items-center gap-2 mb-1">
                {runResult.error ? (
                  <XCircle className="h-4 w-4 text-red-400" />
                ) : runResult.triggered ? (
                  <Bell className="h-4 w-4 text-red-400" />
                ) : (
                  <CheckCircle2 className="h-4 w-4 text-green-400" />
                )}
                <span className="font-semibold">
                  {runResult.error
                    ? "Query Error"
                    : runResult.triggered
                    ? `Alert triggered — ${runResult.resultCount} events found`
                    : `${runResult.resultCount} events found`}
                </span>
                {!runResult.error && (
                  <span className="text-xs text-muted-foreground ml-auto">{runResult.durationMs}ms</span>
                )}
              </div>
              {runResult.error && (
                <p className="text-xs text-red-300 font-mono">{runResult.error}</p>
              )}
            </div>
          )}

          {/* Results table */}
          {runResultRows.length > 0 && columns.length > 0 && (
            <div className="rounded-md border border-border overflow-hidden">
              <div className="text-xs text-muted-foreground px-3 py-1 border-b border-border bg-muted/50">
                Showing {Math.min(runResultRows.length, 100)} rows
              </div>
              <div className="overflow-x-auto max-h-60">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="bg-muted/80">
                      {columns.slice(0, 8).map((col) => (
                        <th key={col} className="text-left px-3 py-1.5 text-muted-foreground font-medium whitespace-nowrap">
                          {col}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {runResultRows.slice(0, 100).map((row, i) => (
                      <tr key={i} className="border-t border-border hover:bg-muted/40">
                        {columns.slice(0, 8).map((col) => (
                          <td key={col} className="px-3 py-1.5 text-foreground/80 whitespace-nowrap max-w-[200px] truncate">
                            {row[col] !== null && row[col] !== undefined ? String(row[col]) : "—"}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Sparkline — last 5 runs */}
          {runHistory.length > 0 && (
            <div>
              <div className="flex items-center gap-2 mb-2">
                <BarChart2 className="h-4 w-4 text-muted-foreground" />
                <span className="text-xs text-muted-foreground font-medium">Last {runHistory.length} runs</span>
                {/* A refused run is stored as a run WITH an error, never as a
                    count — and plotted as 0 here, so say so beside the chart. */}
                {runHistory.some((r) => r.error) && (
                  <span className="text-xs text-red-400" data-testid="text-refused-runs" title={runHistory.find((r) => r.error)?.error ?? ""}>
                    {runHistory.filter((r) => r.error).length} refused — the query did not run
                  </span>
                )}
              </div>
              <div className="h-20 bg-muted/40 rounded-md border border-border px-2">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={sparkData} margin={{ top: 8, right: 4, left: -24, bottom: 0 }}>
                    <defs>
                      <linearGradient id="sparkGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4} />
                        <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <XAxis dataKey="idx" tick={{ fontSize: 9, fill: "#6b7280" }} />
                    <YAxis tick={{ fontSize: 9, fill: "#6b7280" }} allowDecimals={false} />
                    <RechartsTooltip
                      contentStyle={{ background: "#1f2937", border: "1px solid #374151", fontSize: 11 }}
                      formatter={(value: any) => [value, "results"]}
                      labelFormatter={(l: any) => `Run #${l}`}
                    />
                    <Area
                      type="monotone"
                      dataKey="count"
                      stroke="#06b6d4"
                      strokeWidth={1.5}
                      fill="url(#sparkGrad)"
                      dot={{ r: 2, fill: "#06b6d4" }}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {/* Hunt metadata */}
          <div className="grid grid-cols-3 gap-2 text-xs text-muted-foreground">
            <div className="bg-muted/40 rounded px-2 py-1.5">
              <div className="text-muted-foreground font-medium mb-0.5">Schedule</div>
              <div className="flex items-center gap-1">
                <Clock className="h-3 w-3" />
                {scheduleLabel(hunt.schedule)}
              </div>
            </div>
            <div className="bg-muted/40 rounded px-2 py-1.5">
              <div className="text-muted-foreground font-medium mb-0.5">Last Run</div>
              <div>{timeAgo(hunt.lastRunAt)}</div>
            </div>
            <div className="bg-muted/40 rounded px-2 py-1.5">
              <div className="text-muted-foreground font-medium mb-0.5">Alert</div>
              <div className="flex items-center gap-1">
                {hunt.alertOnResults ? (
                  <><Bell className="h-3 w-3 text-amber-400" /> ≥{hunt.alertThreshold}</>
                ) : (
                  <><BellOff className="h-3 w-3" /> Off</>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Create Hunt Dialog ─────────────────────────────────────────────────────────

interface NewHuntDialogProps {
  open: boolean;
  onClose: () => void;
  onCreate: (hunt: SavedHunt) => void;
}

function NewHuntDialog({ open, onClose, onCreate }: NewHuntDialogProps) {
  const [name, setName] = useState("");
  const [query, setQuery] = useState("");
  const [useTemplate, setUseTemplate] = useState(false);
  const { toast } = useToast();

  const mutation = useMutation({
    mutationFn: (data: any) => apiJson<SavedHunt>("/api/hunts", "POST", data),
    onSuccess: (hunt) => {
      toast({ title: "Hunt created", description: `"${hunt.name}" saved.` });
      onCreate(hunt);
      onClose();
      setName(""); setQuery("");
    },
    onError: (err: any) => {
      toast({ title: "Failed", description: err?.message || "Error creating hunt", variant: "destructive" });
    },
  });

  const loadTemplate = (tpl: typeof HUNT_TEMPLATES[0]) => {
    setName(tpl.name);
    setQuery(tpl.query);
    setUseTemplate(false);
  };

  return (
    <Dialog open={open} onOpenChange={onClose}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-foreground">
            <Crosshair className="h-5 w-5 text-cyan-400" />
            New Hunt
          </DialogTitle>
        </DialogHeader>

        {useTemplate ? (
          <div className="space-y-2 py-2">
            <p className="text-xs text-muted-foreground mb-3">Choose a template to start from:</p>
            {HUNT_TEMPLATES.map((tpl) => (
              <button
                key={tpl.name}
                onClick={() => loadTemplate(tpl)}
                className="w-full text-left px-3 py-2.5 rounded border border-border hover:border-cyan-600 hover:bg-muted/50 transition-colors"
              >
                <div className="text-sm font-medium text-foreground">{tpl.name}</div>
                <div className="text-xs text-muted-foreground mt-0.5">{tpl.description}</div>
                <div className="flex gap-1 mt-1">
                  {tpl.tags.map((t) => (
                    <span key={t} className="text-[10px] px-1.5 py-0 rounded-full bg-muted text-muted-foreground">{t}</span>
                  ))}
                </div>
              </button>
            ))}
            <Button variant="ghost" size="sm" className="text-xs mt-1" onClick={() => setUseTemplate(false)}>
              Back to blank
            </Button>
          </div>
        ) : (
          <div className="space-y-3 py-2">
            <div className="space-y-1">
              <Label className="text-xs text-muted-foreground">Hunt Name</Label>
              <Input
                value={name}
                onChange={(e) => setName(e.target.value)}
                
                placeholder="e.g. Lateral Movement Detection"
              />
            </div>
            <div className="space-y-1">
              <Label className="text-xs text-muted-foreground">ExQL Query</Label>
              <Textarea
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className="font-mono text-sm min-h-[80px]"
                placeholder="category:authentication failed | stats count by sourceIp | where count > 10"
              />
            </div>
            <Button
              variant="ghost"
              size="sm"
              className="text-xs text-cyan-400 hover:text-cyan-300 gap-1"
              onClick={() => setUseTemplate(true)}
            >
              <Tag className="h-3 w-3" /> Use a template
            </Button>
          </div>
        )}

        {!useTemplate && (
          <DialogFooter>
            <Button variant="outline" onClick={onClose} className="border-border">Cancel</Button>
            <Button
              onClick={() => mutation.mutate({ name, query })}
              disabled={!name || !query || mutation.isPending}
              className="bg-cyan-700 hover:bg-cyan-600"
            >
              {mutation.isPending ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : <Plus className="h-4 w-4 mr-1" />}
              Create Hunt
            </Button>
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function HuntWorkbenchPage({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [selectedHunt, setSelectedHunt] = useState<SavedHunt | null>(null);
  const [isNewDialogOpen, setIsNewDialogOpen] = useState(false);
  const [tagFilter, setTagFilter] = useState("");
  const [runResult, setRunResult] = useState<RunResponse | null>(null);
  const [templatesSeeded, setTemplatesSeeded] = useState(false);

  // ── Data fetching ───────────────────────────────────────────────────────────

  const { data: hunts = [], isLoading } = useQuery<SavedHunt[]>({
    queryKey: ["/api/hunts"],
    refetchInterval: 30_000,
  });

  const { data: runHistory = [] } = useQuery<HuntResult[]>({
    queryKey: ["/api/hunts", selectedHunt?.id, "results"],
    queryFn: () =>
      selectedHunt
        ? apiJson<HuntResult[]>(`/api/hunts/${selectedHunt.id}/results`, "GET")
        : Promise.resolve([]),
    enabled: !!selectedHunt,
    refetchInterval: 15_000,
  });

  // ── Seed templates if library is empty ─────────────────────────────────────

  const seedMutation = useMutation({
    mutationFn: (tpl: typeof HUNT_TEMPLATES[0]) =>
      apiJson<SavedHunt>("/api/hunts", "POST", {
        name: tpl.name,
        description: tpl.description,
        query: tpl.query,
        tags: tpl.tags,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/hunts"] });
    },
  });

  useEffect(() => {
    if (!isLoading && hunts.length === 0 && !templatesSeeded) {
      setTemplatesSeeded(true);
      // Seed templates one by one (sequential via reduce to avoid rate-limit issues)
      HUNT_TEMPLATES.reduce<Promise<void>>(
        (chain, tpl) => chain.then(() => seedMutation.mutateAsync(tpl).then(() => {})),
        Promise.resolve()
      ).catch(() => {});
    }
  }, [isLoading, hunts.length]);

  // When hunts load and nothing selected yet, select first
  useEffect(() => {
    if (!selectedHunt && hunts.length > 0) {
      setSelectedHunt(hunts[0]);
    }
  }, [hunts.length]);

  // ── Mutations ───────────────────────────────────────────────────────────────

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<SavedHunt> }) =>
      apiJson<SavedHunt>(`/api/hunts/${id}`, "PUT", data),
    onSuccess: (updated) => {
      toast({ title: "Saved", description: `Hunt "${updated.name}" updated.` });
      queryClient.invalidateQueries({ queryKey: ["/api/hunts"] });
      setSelectedHunt(updated);
    },
    onError: (err: any) => {
      toast({ title: "Save failed", description: err?.message || "Error", variant: "destructive" });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/hunts/${id}`, "DELETE"),
    onSuccess: () => {
      toast({ title: "Deleted" });
      queryClient.invalidateQueries({ queryKey: ["/api/hunts"] });
      setSelectedHunt(null);
      setRunResult(null);
    },
    onError: (err: any) => {
      toast({ title: "Delete failed", description: err?.message || "Error", variant: "destructive" });
    },
  });

  const runMutation = useMutation({
    mutationFn: (id: string) => apiJson<RunResponse>(`/api/hunts/${id}/run`, "POST"),
    onSuccess: (result, id) => {
      // Refresh the list (lastRunAt) and the results of the hunt that RAN — not of
      // whichever hunt is selected now.
      queryClient.invalidateQueries({ queryKey: ["/api/hunts"] });
      queryClient.invalidateQueries({ queryKey: ["/api/hunts", id, "results"] });
      if (id !== selectedHunt?.id) {
        // The analyst moved on while this run was in flight. Its result belongs
        // to the hunt that ran; showing it under the hunt now on screen filed it
        // under the wrong hunt. Say what finished instead.
        const ran = hunts.find((h) => h.id === id);
        toast({ title: `Hunt finished: ${ran?.name ?? id.slice(0, 8)}`, description: `${result.resultCount} events found — open it to see them.` });
        return;
      }
      setRunResult(result);
      if (result.triggered) {
        toast({
          title: "Alert triggered!",
          description: `${result.resultCount} events found — threshold met.`,
          variant: "destructive",
        });
      } else {
        toast({
          title: `Hunt complete`,
          description: `${result.resultCount} events found in ${result.durationMs}ms.`,
        });
      }
    },
    onError: (err: any) => {
      toast({ title: "Run failed", description: err?.message || "Error", variant: "destructive" });
    },
  });

  // The editor renders the FRESHEST copy of the selected hunt. `selectedHunt` is
  // the list entry that was clicked (or hunts[0] on load) — a snapshot — so its
  // "Last Run" never moved after a run, even though the list, refreshed by the
  // run's invalidation, already carried the new lastRunAt.
  const shownHunt = selectedHunt ? (hunts.find((h) => h.id === selectedHunt.id) ?? selectedHunt) : null;

  // ── Handlers ────────────────────────────────────────────────────────────────

  const handleSave = useCallback(
    (data: Partial<SavedHunt>) => {
      if (!selectedHunt) return;
      updateMutation.mutate({ id: selectedHunt.id, data });
    },
    [selectedHunt, updateMutation]
  );

  const handleDelete = useCallback(
    (id: string) => {
      if (!confirm("Delete this hunt?")) return;
      deleteMutation.mutate(id);
    },
    [deleteMutation]
  );

  const handleRun = useCallback(
    (id: string, pending?: Partial<SavedHunt>) => {
      setRunResult(null);
      // Save first, then run: the server runs the SAVED query, so an edited
      // one must reach it before the run or the result belongs to text the
      // editor no longer shows. A failed save (its own toast) runs nothing.
      if (!pending) { runMutation.mutate(id); return; }
      updateMutation.mutateAsync({ id, data: pending })
        .then(() => runMutation.mutate(id))
        .catch(() => { /* the save's onError already said why; nothing ran */ });
    },
    [runMutation, updateMutation]
  );

  const handleHuntCreated = (hunt: SavedHunt) => {
    queryClient.invalidateQueries({ queryKey: ["/api/hunts"] });
    setSelectedHunt(hunt);
    setRunResult(null);
  };

  // ── Render ──────────────────────────────────────────────────────────────────

  return (
    <RoleGuard minimum="analyst">
      <div>
        {!embedded && <SIEMNavigation title="Hunt Workbench" icon={Crosshair} />}
        <PageContainer className="max-w-screen-2xl py-4">
          {/* Page header */}
          <div className="flex items-center gap-3 mb-4">
            <Crosshair className="h-6 w-6 text-cyan-400" />
            <div>
              <h1 className="text-xl font-bold text-foreground">Threat Hunt Workbench</h1>
              <p className="text-xs text-muted-foreground">
                Build, schedule, and run ExQL queries as persistent hunts — get alerted when results appear.
              </p>
            </div>
            <div className="ml-auto flex items-center gap-2">
              <Badge variant="outline" className="text-xs text-muted-foreground border-border">
                {hunts.length} hunt{hunts.length !== 1 ? "s" : ""}
              </Badge>
            </div>
          </div>

          {/* Two-panel layout */}
          <div className="flex gap-4 h-[calc(100vh-160px)] min-h-[500px]">
            {/* Left: Library (~30%) */}
            <div className="w-72 flex-shrink-0 rounded-lg border border-border bg-card overflow-hidden flex flex-col">
              {isLoading ? (
                <div className="flex items-center justify-center h-full">
                  <Loader2 className="h-6 w-6 animate-spin text-cyan-400" />
                </div>
              ) : (
                <HuntLibrary
                  hunts={hunts}
                  selected={selectedHunt}
                  onSelect={(h) => { setSelectedHunt(h); setRunResult(null); }}
                  onNew={() => setIsNewDialogOpen(true)}
                  tagFilter={tagFilter}
                  onTagFilter={setTagFilter}
                />
              )}
            </div>

            {/* Right: Editor + Results (~70%) */}
            <div className="flex-1 rounded-lg border border-border bg-card overflow-hidden flex flex-col">
              <HuntEditor
                hunt={shownHunt}
                onSave={handleSave}
                onDelete={handleDelete}
                onRun={handleRun}
                isSaving={updateMutation.isPending}
                isRunning={runMutation.isPending && runMutation.variables === selectedHunt?.id}
                runResult={runResult}
                runHistory={runHistory.slice(0, 10)}
              />
            </div>
          </div>
        </PageContainer>

        <NewHuntDialog
          open={isNewDialogOpen}
          onClose={() => setIsNewDialogOpen(false)}
          onCreate={handleHuntCreated}
        />
      </div>
    </RoleGuard>
  );
}
