import { useState, useEffect, Fragment } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { formatDateTime } from "@/lib/clock";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/hooks/use-toast";
import { useWebSocket } from "@/hooks/use-websocket";
import { apiJson } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { coalesce } from "@/lib/coalesce";
import { AgentTripwiresPanel } from "@/components/AgentTripwiresPanel";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import {
  Shield,
  Plus,
  Trash2,
  Edit,
  Play,
  Eye,
  Copy,
  AlertTriangle,
  Activity,
  Globe,
  Key,
  Zap,
  ChevronDown,
  ChevronRight,
  Loader2,
  Check,
  Bug,
  Fish,
  Lock,
  Server,
  FileCode,
} from "lucide-react";

// ── Types ─────────────────────────────────────────────────────────────────────

interface Honeypot {
  id: string;
  tenantId: string;
  name: string;
  description: string | null;
  honeypotType: "http_endpoint" | "fake_login" | "honey_token" | "canary_file" | "fake_service" | "dns_sinkhole";
  path: string | null;
  tokenValue: string | null;
  isActive: boolean;
  triggerCount: number;
  lastTriggeredAt: string | null;
  alertSeverity: "critical" | "high" | "medium";
  responseTemplate: string | null;
  metadata: any;
  createdBy: string | null;
  createdAt: string;
  updatedAt: string;
}

interface DeceptionEvent {
  id: string;
  tenantId: string;
  honeypotId: string;
  eventType: string;
  sourceIp: string | null;
  sourcePort: string | null;
  userAgent: string | null;
  requestMethod: string | null;
  requestPath: string | null;
  requestBody: string | null;
  requestHeaders: any;
  attackerFingerprint: string | null;
  geoCountry: string | null;
  geoCity: string | null;
  isTor: boolean;
  isVpn: boolean;
  isProxy: boolean;
  alertId: string | null;
  isTest: boolean;
  createdAt: string;
}

interface DeceptionStats {
  totalHoneypots: number;
  activeHoneypots: number;
  totalTriggers: number;
  triggersToday: number;
  triggersThisWeek: number;
  uniqueAttackerIps: number;
  topTriggeredHoneypot: { name: string; triggerCount: number } | null;
  recentEvents: DeceptionEvent[];
}

interface AttackerIntel {
  sourceIp: string | null;
  hitCount: number;
  firstSeen: string;
  lastSeen: string;
  trapsTriggered: number;
}

interface EventsResponse {
  events: DeceptionEvent[];
  total: number;
  page: number;
  limit: number;
  pages: number;
}

// ── Constants ─────────────────────────────────────────────────────────────────

const HONEYPOT_TYPE_LABELS: Record<string, string> = {
  http_endpoint: "HTTP Endpoint",
  fake_login: "Fake Login",
  honey_token: "Honey Token",
  canary_file: "Canary File",
  fake_service: "Fake Service",
  dns_sinkhole: "DNS Sinkhole",
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: "bg-red-600 text-zinc-50",
  high: "bg-orange-500 text-zinc-50",
  medium: "bg-yellow-500 text-black",
};

const TYPE_ICONS: Record<string, React.ComponentType<{ className?: string }>> = {
  http_endpoint: Globe,
  fake_login: Lock,
  honey_token: Key,
  canary_file: FileCode,
  fake_service: Server,
  dns_sinkhole: Activity,
};

// Quick-add trap templates
const TRAP_TEMPLATES = [
  { label: "/.env", path: "/.env", type: "canary_file", severity: "critical" as const },
  { label: "/admin", path: "/admin", type: "fake_login", severity: "critical" as const },
  { label: "/.git/config", path: "/.git/config", type: "canary_file", severity: "critical" as const },
  { label: "/backup.sql", path: "/backup.sql", type: "canary_file", severity: "critical" as const },
  { label: "/wp-admin", path: "/wp-admin/admin-ajax.php", type: "http_endpoint", severity: "high" as const },
  { label: "/.DS_Store", path: "/.DS_Store", type: "canary_file", severity: "high" as const },
  { label: "/phpMyAdmin", path: "/phpMyAdmin/index.php", type: "http_endpoint", severity: "high" as const },
  { label: "/config.php", path: "/config.php", type: "canary_file", severity: "critical" as const },
];

// ── Helpers ───────────────────────────────────────────────────────────────────

function maskToken(token: string | null): string {
  if (!token) return "—";
  if (token.length <= 12) return token.slice(0, 4) + "****";
  return token.slice(0, 8) + "****" + token.slice(-4);
}

function formatDate(ts: string | null | undefined): string {
  if (!ts) return "Never";
  return formatDateTime(ts);
}

function timeAgo(ts: string | null | undefined): string {
  if (!ts) return "Never";
  const diff = Date.now() - new Date(ts).getTime();
  if (diff < 60_000) return "just now";
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)}m ago`;
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)}h ago`;
  return `${Math.floor(diff / 86_400_000)}d ago`;
}

function countryFlag(country: string | null): string {
  if (!country) return "";
  const cc = country.toUpperCase().slice(0, 2);
  if (cc.length !== 2) return "";
  const offset = 127397;
  return String.fromCodePoint(...cc.split("").map((c) => c.charCodeAt(0) + offset));
}

// ── Main Component ────────────────────────────────────────────────────────────

export default function DeceptionPage() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { subscribe } = useWebSocket();

  // Dialog state
  const [isAddTrapOpen, setIsAddTrapOpen] = useState(false);
  const [isGenTokenOpen, setIsGenTokenOpen] = useState(false);
  const [editHoneypot, setEditHoneypot] = useState<Honeypot | null>(null);
  const [expandedEvent, setExpandedEvent] = useState<string | null>(null);
  const [copiedToken, setCopiedToken] = useState<string | null>(null);

  // Form state — Add Trap
  const [trapForm, setTrapForm] = useState({
    name: "",
    description: "",
    honeypotType: "http_endpoint" as Honeypot["honeypotType"],
    path: "",
    alertSeverity: "critical" as Honeypot["alertSeverity"],
  });

  // Form state — Edit Trap
  const [editForm, setEditForm] = useState({
    name: "",
    description: "",
    alertSeverity: "critical" as Honeypot["alertSeverity"],
    path: "",
  });

  // Form state — Generate Token
  const [tokenForm, setTokenForm] = useState({
    name: "",
    description: "",
    tokenType: "generic" as "github" | "aws_access_key" | "aws_secret" | "slack" | "generic",
    alertSeverity: "critical" as Honeypot["alertSeverity"],
  });

  // Event filters
  const [eventHoneypotFilter, setEventHoneypotFilter] = useState("");
  const [eventTimeRange, setEventTimeRange] = useState("24h");
  const [eventPage, setEventPage] = useState(1);

  // ── Queries ─────────────────────────────────────────────────────────────────

  const { data: honeypots = [], isLoading: honeypotsLoading, isError: honeypotsError } = useQuery<Honeypot[]>({
    queryKey: ["/api/deception/honeypots"],
  });
  const safeHoneypots = Array.isArray(honeypots) ? honeypots : [];

  const { data: stats } = useQuery<DeceptionStats>({
    queryKey: ["/api/deception/stats"],
    refetchInterval: 60_000,
  });

  const { data: eventsData, isLoading: eventsLoading } = useQuery<EventsResponse>({
    queryKey: [
      "/api/deception/events",
      { honeypotId: eventHoneypotFilter, timeRange: eventTimeRange, page: eventPage },
    ],
    queryFn: () => {
      const params = new URLSearchParams({
        page: String(eventPage),
        limit: "50",
        timeRange: eventTimeRange,
      });
      if (eventHoneypotFilter) params.set("honeypotId", eventHoneypotFilter);
      return apiJson(`/api/deception/events?${params.toString()}`);
    },
  });
  const events = eventsData?.events ?? [];

  const { data: honeyTokens = [], isLoading: tokensLoading } = useQuery<Honeypot[]>({
    queryKey: ["/api/deception/honey-tokens"],
  });
  const safeTokens = Array.isArray(honeyTokens) ? honeyTokens : [];

  const { data: attackerIntel = [] } = useQuery<AttackerIntel[]>({
    queryKey: ["/api/deception/attacker-intel"],
    refetchInterval: 60_000,
  });
  const safeIntel = Array.isArray(attackerIntel) ? attackerIntel : [];

  // /attacker-intel is a TOP-50 list, so summary cards must not be folded over it
  // — "Total Unique IPs" capped at 50 and "Total Hits ... across all traps" summed
  // only the 50 busiest IPs. Counted over every event in the window instead.
  const { data: intelSummary } = useQuery<{ uniqueIps: number; totalHits: number; trapsTriggered: number }>({
    queryKey: ["/api/deception/attacker-intel/summary"],
    refetchInterval: 60_000,
  });

  // ── Real-time WebSocket ──────────────────────────────────────────────────────

  // Coalesced: honeypots are precisely what automated scanners hammer — a bot
  // probing a trapped endpoint tens of times per second used to fire 4 refetches
  // and a toast PER HIT, turning the page into a refetch storm mid-attack.
  useEffect(() => {
    const lastHit = { current: null as any };
    const flush = coalesce((n) => {
      const d = lastHit.current;
      toast({
        title: n === 1 ? "Honeypot Triggered!" : `${n} Honeypot Hits!`,
        description: n === 1
          ? `Trap "${d?.honeypotName}" hit from ${d?.sourceIp}`
          : `Latest: trap "${d?.honeypotName}" from ${d?.sourceIp}`,
        variant: "destructive",
      });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/honeypots"] });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/events"] });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/stats"] });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/attacker-intel"] });
      // The summary cards beside the toast read their own key.
      void queryClient.invalidateQueries({ queryKey: ["/api/deception/attacker-intel/summary"] });
    }, 3000);
    const unsub = subscribe("deception_trigger", (data: any) => { lastHit.current = data; flush(); });
    return () => { unsub(); flush.cancel(); };
  }, [subscribe, toast, queryClient]);

  // ── Mutations ────────────────────────────────────────────────────────────────

  const createTrapMutation = useMutation({
    mutationFn: (data: any) => apiJson("/api/deception/honeypots", "POST", data),
    onSuccess: () => {
      toast({ title: "Trap Created", description: "Honeypot is now active and listening." });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/honeypots"] });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/stats"] });
      setIsAddTrapOpen(false);
      setTrapForm({ name: "", description: "", honeypotType: "http_endpoint", path: "", alertSeverity: "critical" });
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" }),
  });

  const quickAddMutation = useMutation({
    mutationFn: (data: any) => apiJson("/api/deception/honeypots", "POST", data),
    onSuccess: (_d, vars) => {
      toast({ title: "Quick Trap Added", description: `Trap for ${vars.path} is now active.` });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/honeypots"] });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/stats"] });
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" }),
  });

  const updateTrapMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: any }) =>
      apiJson(`/api/deception/honeypots/${id}`, "PATCH", data),
    onSuccess: () => {
      toast({ title: "Trap Updated" });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/honeypots"] });
      // An edit can toggle a trap active/inactive: the Active Traps card reads stats.
      void queryClient.invalidateQueries({ queryKey: ["/api/deception/stats"] });
      setEditHoneypot(null);
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" }),
  });

  const deleteTrapMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/deception/honeypots/${id}`, "DELETE"),
    onSuccess: () => {
      toast({ title: "Trap Deleted" });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/honeypots"] });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/stats"] });
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" }),
  });

  const testTrapMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/deception/test/${id}`, "POST"),
    onSuccess: () => {
      toast({ title: "Test Fired", description: "Test event logged (no alert created)." });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/events"] });
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" }),
  });

  const generateTokenMutation = useMutation({
    mutationFn: (data: any) => apiJson("/api/deception/honey-tokens", "POST", data),
    onSuccess: () => {
      toast({ title: "Token Generated", description: "Deploy this token in your code or config files." });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/honey-tokens"] });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/stats"] });
      setIsGenTokenOpen(false);
      setTokenForm({ name: "", description: "", tokenType: "generic", alertSeverity: "critical" });
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" }),
  });

  const deleteTokenMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/deception/honeypots/${id}`, "DELETE"),
    onSuccess: () => {
      toast({ title: "Token Deleted" });
      queryClient.invalidateQueries({ queryKey: ["/api/deception/honey-tokens"] });
      // Tokens are honeypot rows too: Total Traps counts them.
      void queryClient.invalidateQueries({ queryKey: ["/api/deception/stats"] });
    },
    onError: (err: any) => toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" }),
  });

  // ── Handlers ─────────────────────────────────────────────────────────────────

  function handleToggleActive(hp: Honeypot) {
    updateTrapMutation.mutate({ id: hp.id, data: { isActive: !hp.isActive } });
  }

  function handleQuickAdd(tpl: typeof TRAP_TEMPLATES[0]) {
    // Check if path already exists
    const existing = safeHoneypots.find((h) => h.path === tpl.path);
    if (existing) {
      toast({ title: "Already exists", description: `Trap for ${tpl.path} is already configured.` });
      return;
    }
    quickAddMutation.mutate({
      name: `Quick Trap — ${tpl.label}`,
      honeypotType: tpl.type,
      path: tpl.path,
      alertSeverity: tpl.severity,
    });
  }

  function handleCopyToken(value: string, id: string) {
    copyText(value).then((ok) => {
      if (!ok) return;
      setCopiedToken(id);
      toast({ title: "Copied!", description: "Token copied to clipboard." });
      setTimeout(() => setCopiedToken(null), 2000);
    });
  }

  function openEditDialog(hp: Honeypot) {
    setEditHoneypot(hp);
    setEditForm({
      name: hp.name,
      description: hp.description || "",
      alertSeverity: hp.alertSeverity,
      path: hp.path || "",
    });
  }

  function handleSubmitEdit() {
    if (!editHoneypot) return;
    updateTrapMutation.mutate({ id: editHoneypot.id, data: editForm });
  }

  // ── Helpers ──────────────────────────────────────────────────────────────────

  function getTrapName(honeypotId: string): string {
    const hp = safeHoneypots.find((h) => h.id === honeypotId);
    return hp?.name ?? honeypotId.slice(0, 8);
  }

  // Dedup honeypots from tokens (honey-tokens endpoint also returns honeypot rows)
  const nonTokenHoneypots = safeHoneypots.filter((h) => h.honeypotType !== "honey_token");

  // ── Render ───────────────────────────────────────────────────────────────────

  return (
    <RoleGuard minimum="admin" fallback="page">
      <div>
        <SIEMNavigation title="Deception Layer" icon={Fish} backTo="/" />

        <PageContainer>

          {/* Header */}
          <div className="flex items-center justify-between mb-6">
            <div>
              <h2 className="text-2xl font-bold text-foreground">Deception Layer</h2>
              <p className="text-muted-foreground mt-1">
                Honeypots and canary tokens that alert the moment an attacker touches them
              </p>
            </div>
          </div>

          {/* Stats Row */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-8">
            <Card className="border-red-200 dark:border-red-900/40 bg-red-50 dark:bg-red-950/20">
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-red-100 dark:bg-red-900/40">
                    <Fish className="h-5 w-5 text-red-600 dark:text-red-400" />
                  </div>
                  <div>
                    <p className="text-xs text-muted-foreground font-medium uppercase tracking-wide">Total Traps</p>
                    <p className="text-2xl font-bold text-red-700 dark:text-red-300">
                      {stats?.totalHoneypots ?? safeHoneypots.length}
                    </p>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card className="border-orange-200 dark:border-orange-900/40 bg-orange-50 dark:bg-orange-950/20">
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-orange-100 dark:bg-orange-900/40">
                    <Shield className="h-5 w-5 text-orange-600 dark:text-orange-400" />
                  </div>
                  <div>
                    <p className="text-xs text-muted-foreground font-medium uppercase tracking-wide">Active Traps</p>
                    <p className="text-2xl font-bold text-orange-700 dark:text-orange-300">
                      {stats?.activeHoneypots ?? safeHoneypots.filter((h) => h.isActive).length}
                    </p>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card className="border-red-200 dark:border-red-900/40 bg-red-50 dark:bg-red-950/20">
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-red-100 dark:bg-red-900/40">
                    <Zap className="h-5 w-5 text-red-600 dark:text-red-400" />
                  </div>
                  <div>
                    <p className="text-xs text-muted-foreground font-medium uppercase tracking-wide">Triggers Today</p>
                    <p className="text-2xl font-bold text-red-700 dark:text-red-300">
                      {stats?.triggersToday ?? 0}
                    </p>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card className="border-orange-200 dark:border-orange-900/40 bg-orange-50 dark:bg-orange-950/20">
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-orange-100 dark:bg-orange-900/40">
                    <Globe className="h-5 w-5 text-orange-600 dark:text-orange-400" />
                  </div>
                  <div>
                    <p className="text-xs text-muted-foreground font-medium uppercase tracking-wide">Unique Attackers (7d)</p>
                    <p className="text-2xl font-bold text-orange-700 dark:text-orange-300">
                      {stats?.uniqueAttackerIps ?? 0}
                    </p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Tabs */}
          <Tabs defaultValue="honeypots">
            <TabsList className="mb-6">
              <TabsTrigger value="honeypots">Honeypots</TabsTrigger>
              <TabsTrigger value="tokens">Honey Tokens</TabsTrigger>
              <TabsTrigger value="tripwires" data-testid="tab-agent-tripwires">Agent Tripwires</TabsTrigger>
              <TabsTrigger value="events">Events</TabsTrigger>
              <TabsTrigger value="intel">Attacker Intel</TabsTrigger>
            </TabsList>

            <TabsContent value="tripwires">
              <AgentTripwiresPanel />
            </TabsContent>

            {/* ── Honeypots Tab ── */}
            <TabsContent value="honeypots">
              <Card>
                <CardHeader className="pb-3">
                  <div className="flex items-center justify-between">
                    <CardTitle className="text-lg">Configured Traps</CardTitle>
                    <Dialog open={isAddTrapOpen} onOpenChange={setIsAddTrapOpen}>
                      <DialogTrigger asChild>
                        <Button size="sm" className="bg-red-600 hover:bg-red-700 text-zinc-50">
                          <Plus className="h-4 w-4 mr-1" /> Add Trap
                        </Button>
                      </DialogTrigger>
                      <DialogContent className="max-w-lg">
                        <DialogHeader>
                          <DialogTitle>Add Honeypot Trap</DialogTitle>
                        </DialogHeader>
                        <div className="space-y-4 mt-2">
                          <div>
                            <Label>Trap Name</Label>
                            <Input
                              placeholder="e.g., Fake Admin Login"
                              value={trapForm.name}
                              onChange={(e) => setTrapForm((f) => ({ ...f, name: e.target.value }))}
                            />
                          </div>
                          <div>
                            <Label>Type</Label>
                            <Select
                              value={trapForm.honeypotType}
                              onValueChange={(v) =>
                                setTrapForm((f) => ({ ...f, honeypotType: v as Honeypot["honeypotType"] }))
                              }
                            >
                              <SelectTrigger>
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {Object.entries(HONEYPOT_TYPE_LABELS).map(([val, label]) => (
                                  <SelectItem key={val} value={val}>{label}</SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>
                          {trapForm.honeypotType !== "honey_token" && (
                            <div>
                              <Label>URL Path</Label>
                              <Input
                                placeholder="e.g., /.env or /admin"
                                value={trapForm.path}
                                onChange={(e) => setTrapForm((f) => ({ ...f, path: e.target.value }))}
                              />
                            </div>
                          )}
                          <div>
                            <Label>Alert Severity</Label>
                            <Select
                              value={trapForm.alertSeverity}
                              onValueChange={(v) =>
                                setTrapForm((f) => ({ ...f, alertSeverity: v as Honeypot["alertSeverity"] }))
                              }
                            >
                              <SelectTrigger>
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="critical">Critical</SelectItem>
                                <SelectItem value="high">High</SelectItem>
                                <SelectItem value="medium">Medium</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                          <div>
                            <Label>Description (optional)</Label>
                            <Textarea
                              placeholder="Notes about this trap..."
                              rows={2}
                              value={trapForm.description}
                              onChange={(e) => setTrapForm((f) => ({ ...f, description: e.target.value }))}
                            />
                          </div>
                          <Button
                            className="w-full bg-red-600 hover:bg-red-700 text-zinc-50"
                            disabled={!trapForm.name || createTrapMutation.isPending}
                            onClick={() => createTrapMutation.mutate(trapForm)}
                          >
                            {createTrapMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                            Create Trap
                          </Button>
                        </div>
                      </DialogContent>
                    </Dialog>
                  </div>
                </CardHeader>

                {/* Quick-Add Templates */}
                <CardContent className="pb-3 border-b border-border">
                  <p className="text-xs text-muted-foreground mb-2 font-medium">Quick-Add Common Traps</p>
                  <div className="flex flex-wrap gap-2">
                    {TRAP_TEMPLATES.map((tpl) => {
                      const exists = safeHoneypots.some((h) => h.path === tpl.path);
                      return (
                        <Button
                          key={tpl.path}
                          variant="outline"
                          size="sm"
                          className={exists ? "opacity-50 cursor-not-allowed" : "border-red-200 text-red-700 hover:bg-red-50 dark:border-red-800 dark:text-red-400"}
                          disabled={exists || quickAddMutation.isPending}
                          onClick={() => handleQuickAdd(tpl)}
                        >
                          {exists ? <Check className="h-3 w-3 mr-1" /> : <Plus className="h-3 w-3 mr-1" />}
                          {tpl.label}
                        </Button>
                      );
                    })}
                  </div>
                </CardContent>

                <CardContent className="pt-4">
                  {honeypotsLoading ? (
                    <div className="flex justify-center py-8">
                      <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
                    </div>
                  ) : honeypotsError ? (
                    <div className="text-center py-8 text-red-500">
                      <p>Failed to load honeypots. Please refresh the page.</p>
                    </div>
                  ) : nonTokenHoneypots.length === 0 ? (
                    <div className="text-center py-8 text-muted-foreground">
                      <Fish className="h-8 w-8 mx-auto mb-2 opacity-40" />
                      <p>No traps configured yet. Add one above or use Quick-Add.</p>
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-sm">
                        <thead>
                          <tr className="text-left text-xs text-muted-foreground border-b border-border">
                            <th className="pb-2 pr-4">Name</th>
                            <th className="pb-2 pr-4">Type</th>
                            <th className="pb-2 pr-4">Path / Value</th>
                            <th className="pb-2 pr-4">Status</th>
                            <th className="pb-2 pr-4">Triggers</th>
                            <th className="pb-2 pr-4">Last Hit</th>
                            <th className="pb-2">Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {nonTokenHoneypots.map((hp) => {
                            const Icon = TYPE_ICONS[hp.honeypotType] || Globe;
                            return (
                              <tr
                                key={hp.id}
                                className="border-b border-border/60 hover:bg-muted/40"
                              >
                                <td className="py-2 pr-4">
                                  <div className="flex items-center gap-2">
                                    <Icon className="h-4 w-4 text-muted-foreground flex-shrink-0" />
                                    <span className="font-medium truncate max-w-[160px]">{hp.name}</span>
                                  </div>
                                </td>
                                <td className="py-2 pr-4">
                                  <Badge variant="outline" className="text-xs whitespace-nowrap">
                                    {HONEYPOT_TYPE_LABELS[hp.honeypotType]}
                                  </Badge>
                                </td>
                                <td className="py-2 pr-4">
                                  <code className="text-xs bg-muted px-1.5 py-0.5 rounded font-mono truncate max-w-[160px] block">
                                    {hp.path || maskToken(hp.tokenValue)}
                                  </code>
                                </td>
                                <td className="py-2 pr-4">
                                  <div className="flex items-center gap-2">
                                    <Switch
                                      checked={hp.isActive}
                                      onCheckedChange={() => handleToggleActive(hp)}
                                      disabled={updateTrapMutation.isPending && updateTrapMutation.variables?.id === hp.id}
                                      aria-label={`${hp.isActive ? 'Deactivate' : 'Activate'} ${hp.name || 'honeypot'}`}
                                    />
                                    <span className={`text-xs ${hp.isActive ? "text-green-600" : "text-muted-foreground"}`}>
                                      {hp.isActive ? "Active" : "Off"}
                                    </span>
                                  </div>
                                </td>
                                <td className="py-2 pr-4">
                                  <span className={`font-bold ${(hp.triggerCount || 0) > 0 ? "text-red-600" : "text-muted-foreground"}`}>
                                    {hp.triggerCount || 0}
                                  </span>
                                </td>
                                <td className="py-2 pr-4 text-xs text-muted-foreground whitespace-nowrap">
                                  {timeAgo(hp.lastTriggeredAt)}
                                </td>
                                <td className="py-2">
                                  <div className="flex items-center gap-1">
                                    <Button
                                      variant="ghost"
                                      size="sm"
                                      className="h-7 w-7 p-0"
                                      title="Edit"
                                      onClick={() => openEditDialog(hp)}
                                    >
                                      <Edit className="h-3.5 w-3.5" />
                                    </Button>
                                    <Button
                                      variant="ghost"
                                      size="sm"
                                      className="h-7 w-7 p-0 text-orange-500 hover:text-orange-700"
                                      title="Test Trigger"
                                      disabled={testTrapMutation.isPending && testTrapMutation.variables === hp.id}
                                      onClick={() => testTrapMutation.mutate(hp.id)}
                                    >
                                      <Play className="h-3.5 w-3.5" />
                                    </Button>
                                    <Button
                                      variant="ghost"
                                      size="sm"
                                      className="h-7 w-7 p-0 text-red-500 hover:text-red-700"
                                      title="Delete"
                                      disabled={deleteTrapMutation.isPending && deleteTrapMutation.variables === hp.id}
                                      onClick={() => { if (confirm(`Delete honeypot "${hp.name}"? This cannot be undone.`)) deleteTrapMutation.mutate(hp.id); }}
                                    >
                                      <Trash2 className="h-3.5 w-3.5" />
                                    </Button>
                                  </div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Edit Dialog */}
              {editHoneypot && (
                <Dialog open={!!editHoneypot} onOpenChange={(open) => !open && setEditHoneypot(null)}>
                  <DialogContent className="max-w-lg">
                    <DialogHeader>
                      <DialogTitle>Edit Trap — {editHoneypot.name}</DialogTitle>
                    </DialogHeader>
                    <div className="space-y-4 mt-2">
                      <div>
                        <Label>Name</Label>
                        <Input
                          value={editForm.name}
                          onChange={(e) => setEditForm((f) => ({ ...f, name: e.target.value }))}
                        />
                      </div>
                      <div>
                        <Label>Path</Label>
                        <Input
                          value={editForm.path}
                          onChange={(e) => setEditForm((f) => ({ ...f, path: e.target.value }))}
                        />
                      </div>
                      <div>
                        <Label>Alert Severity</Label>
                        <Select
                          value={editForm.alertSeverity}
                          onValueChange={(v) =>
                            setEditForm((f) => ({ ...f, alertSeverity: v as Honeypot["alertSeverity"] }))
                          }
                        >
                          <SelectTrigger>
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="critical">Critical</SelectItem>
                            <SelectItem value="high">High</SelectItem>
                            <SelectItem value="medium">Medium</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <div>
                        <Label>Description</Label>
                        <Textarea
                          rows={2}
                          value={editForm.description}
                          onChange={(e) => setEditForm((f) => ({ ...f, description: e.target.value }))}
                        />
                      </div>
                      <div className="flex gap-2">
                        <Button
                          className="flex-1"
                          onClick={handleSubmitEdit}
                          disabled={updateTrapMutation.isPending}
                        >
                          {updateTrapMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                          Save Changes
                        </Button>
                        <Button variant="outline" onClick={() => setEditHoneypot(null)}>
                          Cancel
                        </Button>
                      </div>
                    </div>
                  </DialogContent>
                </Dialog>
              )}
            </TabsContent>

            {/* ── Honey Tokens Tab ── */}
            <TabsContent value="tokens">
              <Card>
                <CardHeader className="pb-3">
                  <div className="flex items-center justify-between">
                    <div>
                      <CardTitle className="text-lg">Honey Tokens</CardTitle>
                      <p className="text-sm text-muted-foreground mt-0.5">
                        Deploy these fake credentials in config files, code repos, or internal wikis. Any use fires an instant alert.
                      </p>
                    </div>
                    <Dialog open={isGenTokenOpen} onOpenChange={setIsGenTokenOpen}>
                      <DialogTrigger asChild>
                        <Button size="sm" className="bg-orange-600 hover:bg-orange-700 text-zinc-50">
                          <Key className="h-4 w-4 mr-1" /> Generate Token
                        </Button>
                      </DialogTrigger>
                      <DialogContent className="max-w-lg">
                        <DialogHeader>
                          <DialogTitle>Generate Honey Token</DialogTitle>
                        </DialogHeader>
                        <div className="space-y-4 mt-2">
                          <div>
                            <Label>Token Name</Label>
                            <Input
                              placeholder="e.g., GitHub token in CI/CD config"
                              value={tokenForm.name}
                              onChange={(e) => setTokenForm((f) => ({ ...f, name: e.target.value }))}
                            />
                          </div>
                          <div>
                            <Label>Token Type</Label>
                            <Select
                              value={tokenForm.tokenType}
                              onValueChange={(v) =>
                                setTokenForm((f) => ({
                                  ...f,
                                  tokenType: v as typeof tokenForm.tokenType,
                                }))
                              }
                            >
                              <SelectTrigger>
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="github">GitHub Token (ghp_...)</SelectItem>
                                <SelectItem value="aws_access_key">AWS Access Key (AKIA...)</SelectItem>
                                <SelectItem value="aws_secret">AWS Secret Key</SelectItem>
                                <SelectItem value="slack">Slack Bot Token (xoxb-...)</SelectItem>
                                <SelectItem value="generic">Generic API Key</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                          <div>
                            <Label>Alert Severity</Label>
                            <Select
                              value={tokenForm.alertSeverity}
                              onValueChange={(v) =>
                                setTokenForm((f) => ({ ...f, alertSeverity: v as Honeypot["alertSeverity"] }))
                              }
                            >
                              <SelectTrigger>
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="critical">Critical</SelectItem>
                                <SelectItem value="high">High</SelectItem>
                                <SelectItem value="medium">Medium</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                          <div>
                            <Label>Description (optional)</Label>
                            <Textarea
                              placeholder="Where will this token be deployed?"
                              rows={2}
                              value={tokenForm.description}
                              onChange={(e) => setTokenForm((f) => ({ ...f, description: e.target.value }))}
                            />
                          </div>
                          <Button
                            className="w-full bg-orange-600 hover:bg-orange-700 text-zinc-50"
                            disabled={!tokenForm.name || generateTokenMutation.isPending}
                            onClick={() => generateTokenMutation.mutate(tokenForm)}
                          >
                            {generateTokenMutation.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                            Generate Token
                          </Button>
                        </div>
                      </DialogContent>
                    </Dialog>
                  </div>
                </CardHeader>
                <CardContent>
                  {tokensLoading ? (
                    <div className="flex justify-center py-8">
                      <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
                    </div>
                  ) : safeTokens.length === 0 ? (
                    <div className="text-center py-8 text-muted-foreground">
                      <Key className="h-8 w-8 mx-auto mb-2 opacity-40" />
                      <p>No honey tokens yet. Generate one to start canary monitoring.</p>
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-sm">
                        <thead>
                          <tr className="text-left text-xs text-muted-foreground border-b border-border">
                            <th className="pb-2 pr-4">Name</th>
                            <th className="pb-2 pr-4">Type</th>
                            <th className="pb-2 pr-4">Token Value</th>
                            <th className="pb-2 pr-4">Severity</th>
                            <th className="pb-2 pr-4">Triggers</th>
                            <th className="pb-2 pr-4">Created</th>
                            <th className="pb-2">Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {safeTokens.map((token) => (
                            <tr
                              key={token.id}
                              className="border-b border-border/60 hover:bg-muted/40"
                            >
                              <td className="py-2 pr-4">
                                <span className="font-medium">{token.name}</span>
                              </td>
                              <td className="py-2 pr-4">
                                <Badge variant="outline" className="text-xs">
                                  {(token.metadata as any)?.tokenType ?? "generic"}
                                </Badge>
                              </td>
                              <td className="py-2 pr-4">
                                <div className="flex items-center gap-2">
                                  <code className="text-xs bg-muted px-1.5 py-0.5 rounded font-mono">
                                    {maskToken(token.tokenValue)}
                                  </code>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    className="h-6 w-6 p-0"
                                    title="Copy full token"
                                    onClick={() => handleCopyToken(token.tokenValue || "", token.id)}
                                  >
                                    {copiedToken === token.id ? (
                                      <Check className="h-3 w-3 text-green-500" />
                                    ) : (
                                      <Copy className="h-3 w-3" />
                                    )}
                                  </Button>
                                </div>
                              </td>
                              <td className="py-2 pr-4">
                                <Badge className={SEVERITY_COLORS[token.alertSeverity]}>
                                  {token.alertSeverity}
                                </Badge>
                              </td>
                              <td className="py-2 pr-4">
                                <span className={`font-bold ${(token.triggerCount || 0) > 0 ? "text-red-600" : "text-muted-foreground"}`}>
                                  {token.triggerCount || 0}
                                </span>
                              </td>
                              <td className="py-2 pr-4 text-xs text-muted-foreground">
                                {timeAgo(token.createdAt)}
                              </td>
                              <td className="py-2">
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="h-7 w-7 p-0 text-red-500 hover:text-red-700"
                                  title="Delete"
                                  disabled={deleteTokenMutation.isPending && deleteTokenMutation.variables === token.id}
                                  onClick={() => { if (confirm(`Delete honeytoken "${token.name}"? This cannot be undone.`)) deleteTokenMutation.mutate(token.id); }}
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </CardContent>
              </Card>
            </TabsContent>

            {/* ── Events Tab ── */}
            <TabsContent value="events">
              <Card>
                <CardHeader className="pb-3">
                  <div className="flex items-center justify-between flex-wrap gap-3">
                    <CardTitle className="text-lg">Deception Events</CardTitle>
                    <div className="flex items-center gap-2 flex-wrap">
                      <Select value={eventHoneypotFilter} onValueChange={(v) => { setEventHoneypotFilter(v === "all" ? "" : v); setEventPage(1); }}>
                        <SelectTrigger className="w-44 h-8 text-xs">
                          <SelectValue placeholder="All traps" />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="all">All traps</SelectItem>
                          {safeHoneypots.map((hp) => (
                            <SelectItem key={hp.id} value={hp.id}>{hp.name}</SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                      <Select value={eventTimeRange} onValueChange={(v) => { setEventTimeRange(v); setEventPage(1); }}>
                        <SelectTrigger className="w-28 h-8 text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="1h">Last 1h</SelectItem>
                          <SelectItem value="24h">Last 24h</SelectItem>
                          <SelectItem value="7d">Last 7d</SelectItem>
                          <SelectItem value="30d">Last 30d</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                </CardHeader>
                <CardContent>
                  {eventsLoading ? (
                    <div className="flex justify-center py-8">
                      <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
                    </div>
                  ) : events.length === 0 ? (
                    <div className="text-center py-8 text-muted-foreground">
                      <Activity className="h-8 w-8 mx-auto mb-2 opacity-40" />
                      <p>No events in this time range. Attackers haven't found the traps yet.</p>
                    </div>
                  ) : (
                    <>
                      <div className="overflow-x-auto">
                        <table className="w-full text-sm">
                          <thead>
                            <tr className="text-left text-xs text-muted-foreground border-b border-border">
                              <th className="pb-2 pr-2 w-5"></th>
                              <th className="pb-2 pr-4">Time</th>
                              <th className="pb-2 pr-4">Source IP</th>
                              <th className="pb-2 pr-4">Trap</th>
                              <th className="pb-2 pr-4">Method</th>
                              <th className="pb-2 pr-4">User Agent</th>
                              <th className="pb-2">Type</th>
                            </tr>
                          </thead>
                          <tbody>
                            {events.map((evt) => (
                              <Fragment key={evt.id}>
                                <tr
                                  key={evt.id}
                                  className="border-b border-border/60 hover:bg-muted/40 cursor-pointer"
                                  onClick={() => setExpandedEvent(expandedEvent === evt.id ? null : evt.id)}
                                >
                                  <td className="py-2 pr-2 text-muted-foreground">
                                    {expandedEvent === evt.id ? (
                                      <ChevronDown className="h-3.5 w-3.5" />
                                    ) : (
                                      <ChevronRight className="h-3.5 w-3.5" />
                                    )}
                                  </td>
                                  <td className="py-2 pr-4 text-xs text-muted-foreground whitespace-nowrap">
                                    {formatDate(evt.createdAt)}
                                  </td>
                                  <td className="py-2 pr-4">
                                    <code className="text-xs font-mono font-semibold text-red-600 dark:text-red-400">
                                      {evt.sourceIp || "—"}
                                    </code>
                                    {evt.isTest && (
                                      <Badge variant="outline" className="ml-1 text-xs py-0 border-yellow-400 text-yellow-600">test</Badge>
                                    )}
                                  </td>
                                  <td className="py-2 pr-4">
                                    <span className="text-xs font-medium truncate max-w-[140px] block">
                                      {getTrapName(evt.honeypotId)}
                                    </span>
                                  </td>
                                  <td className="py-2 pr-4">
                                    <Badge variant="outline" className="text-xs">
                                      {evt.requestMethod || "—"}
                                    </Badge>
                                  </td>
                                  <td className="py-2 pr-4 text-xs text-muted-foreground truncate max-w-[200px]">
                                    {evt.userAgent || "—"}
                                  </td>
                                  <td className="py-2">
                                    <Badge variant="outline" className="text-xs">
                                      {evt.eventType}
                                    </Badge>
                                  </td>
                                </tr>
                                {expandedEvent === evt.id && (
                                  <tr key={`${evt.id}-expand`} className="bg-muted/40">
                                    <td colSpan={7} className="px-4 py-3">
                                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                                        <div className="space-y-1.5">
                                          <p><span className="font-medium text-muted-foreground">Path:</span> {evt.requestPath || "—"}</p>
                                          <p><span className="font-medium text-muted-foreground">Fingerprint:</span> <code className="font-mono">{evt.attackerFingerprint || "—"}</code></p>
                                          <p><span className="font-medium text-muted-foreground">Alert ID:</span> {evt.alertId || "—"}</p>
                                          {evt.geoCountry && (
                                            <p><span className="font-medium text-muted-foreground">Geo:</span> {countryFlag(evt.geoCountry)} {evt.geoCity ? `${evt.geoCity}, ` : ""}{evt.geoCountry}</p>
                                          )}
                                          <div className="flex gap-3">
                                            {evt.isTor && <Badge variant="outline" className="text-xs border-red-400 text-red-600">TOR</Badge>}
                                            {evt.isVpn && <Badge variant="outline" className="text-xs border-orange-400 text-orange-600">VPN</Badge>}
                                            {evt.isProxy && <Badge variant="outline" className="text-xs border-yellow-400 text-yellow-600">Proxy</Badge>}
                                          </div>
                                        </div>
                                        <div>
                                          <p className="font-medium text-muted-foreground mb-1">Request Body:</p>
                                          <pre className="bg-muted p-2 rounded text-xs overflow-auto max-h-32 whitespace-pre-wrap break-all">
                                            {evt.requestBody || "(empty)"}
                                          </pre>
                                        </div>
                                      </div>
                                    </td>
                                  </tr>
                                )}
                              </Fragment>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      {/* Pagination */}
                      {eventsData && eventsData.pages > 1 && (
                        <div className="flex items-center justify-between mt-4">
                          <p className="text-xs text-muted-foreground">
                            Page {eventsData.page} of {eventsData.pages} ({eventsData.total} events)
                          </p>
                          <div className="flex gap-2">
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={eventPage <= 1}
                              onClick={() => setEventPage((p) => p - 1)}
                            >
                              Previous
                            </Button>
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={eventPage >= eventsData.pages}
                              onClick={() => setEventPage((p) => p + 1)}
                            >
                              Next
                            </Button>
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </CardContent>
              </Card>
            </TabsContent>

            {/* ── Attacker Intel Tab ── */}
            <TabsContent value="intel">
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-lg">Attacker Intelligence (Last 7 Days)</CardTitle>
                  <p className="text-sm text-muted-foreground">
                    Aggregated intelligence from all honeypot triggers — top attacking IPs and their behavior patterns.
                  </p>
                </CardHeader>
                <CardContent>
                  {safeIntel.length === 0 ? (
                    <div className="text-center py-8 text-muted-foreground">
                      <Globe className="h-8 w-8 mx-auto mb-2 opacity-40" />
                      <p>No attacker data in the past 7 days.</p>
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-sm">
                        <thead>
                          <tr className="text-left text-xs text-muted-foreground border-b border-border">
                            <th className="pb-2 pr-4">#</th>
                            <th className="pb-2 pr-4">Source IP</th>
                            <th className="pb-2 pr-4">Hit Count</th>
                            <th className="pb-2 pr-4">Traps Hit</th>
                            <th className="pb-2 pr-4">First Seen</th>
                            <th className="pb-2 pr-4">Last Seen</th>
                            <th className="pb-2">Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {safeIntel.slice(0, 10).map((intel, idx) => (
                            <tr
                              key={intel.sourceIp ?? idx}
                              className="border-b border-border/60 hover:bg-muted/40"
                            >
                              <td className="py-2 pr-4 text-muted-foreground font-mono text-xs">
                                #{idx + 1}
                              </td>
                              <td className="py-2 pr-4">
                                <code className="font-mono text-sm font-bold text-red-600 dark:text-red-400">
                                  {intel.sourceIp || "unknown"}
                                </code>
                              </td>
                              <td className="py-2 pr-4">
                                <div className="flex items-center gap-2">
                                  <span className="font-bold text-red-700 dark:text-red-300">
                                    {intel.hitCount}
                                  </span>
                                  <div
                                    className="h-1.5 rounded-full bg-red-200 dark:bg-red-900 overflow-hidden"
                                    style={{ width: "60px" }}
                                  >
                                    <div
                                      className="h-full bg-red-500 rounded-full"
                                      style={{
                                        width: `${Math.min(100, (intel.hitCount / (safeIntel[0]?.hitCount || 1)) * 100)}%`,
                                      }}
                                    />
                                  </div>
                                </div>
                              </td>
                              <td className="py-2 pr-4">
                                <Badge variant="outline" className="border-orange-300 text-orange-700 dark:border-orange-700 dark:text-orange-400">
                                  {intel.trapsTriggered} trap{Number(intel.trapsTriggered) !== 1 ? "s" : ""}
                                </Badge>
                              </td>
                              <td className="py-2 pr-4 text-xs text-muted-foreground">
                                {formatDate(intel.firstSeen)}
                              </td>
                              <td className="py-2 pr-4 text-xs text-muted-foreground">
                                {timeAgo(intel.lastSeen)}
                              </td>
                              <td className="py-2">
                                <Button
                                  variant="outline"
                                  size="sm"
                                  className="h-7 text-xs border-red-300 text-red-700 hover:bg-red-50 dark:border-red-700 dark:text-red-400"
                                  onClick={async () => {
                                    if (await copyText(intel.sourceIp || "")) {
                                      toast({
                                        title: "IP Copied",
                                        description: `${intel.sourceIp} copied — add to your firewall blocklist.`,
                                      });
                                    } else {
                                      toast({ title: "Copy failed", description: "Could not access the clipboard. Copy the IP manually.", variant: "destructive" });
                                    }
                                  }}
                                >
                                  <Lock className="h-3 w-3 mr-1" /> Block
                                </Button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {/* Summary cards below table */}
                  {safeIntel.length > 0 && (
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-6">
                      <Card className="bg-red-50 dark:bg-red-950/20 border-red-200 dark:border-red-900/40">
                        <CardContent className="pt-4 pb-4">
                          <p className="text-xs text-muted-foreground uppercase tracking-wide font-medium">Most Active Attacker</p>
                          <p className="text-lg font-bold text-red-700 dark:text-red-300 font-mono mt-1">
                            {safeIntel[0]?.sourceIp || "—"}
                          </p>
                          <p className="text-xs text-muted-foreground">{safeIntel[0]?.hitCount ?? 0} hits this week</p>
                        </CardContent>
                      </Card>
                      <Card className="bg-orange-50 dark:bg-orange-950/20 border-orange-200 dark:border-orange-900/40">
                        <CardContent className="pt-4 pb-4">
                          <p className="text-xs text-muted-foreground uppercase tracking-wide font-medium">Total Unique IPs</p>
                          <p className="text-lg font-bold text-orange-700 dark:text-orange-300 mt-1">
                            {intelSummary?.uniqueIps ?? "—"}
                          </p>
                          <p className="text-xs text-muted-foreground">attacking IPs this week</p>
                        </CardContent>
                      </Card>
                      <Card className="bg-red-50 dark:bg-red-950/20 border-red-200 dark:border-red-900/40">
                        <CardContent className="pt-4 pb-4">
                          <p className="text-xs text-muted-foreground uppercase tracking-wide font-medium">Total Hits This Week</p>
                          <p className="text-lg font-bold text-red-700 dark:text-red-300 mt-1">
                            {intelSummary?.totalHits ?? "—"}
                          </p>
                          <p className="text-xs text-muted-foreground">across all traps</p>
                        </CardContent>
                      </Card>
                    </div>
                  )}
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </PageContainer>
      </div>
    </RoleGuard>
  );
}
