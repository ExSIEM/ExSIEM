import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation } from "@tanstack/react-query";
import { apiJson, queryClient } from "@/lib/queryClient";
import { DETECTION_EVENT, UNWIRED_EVENTS, webhookIsWired } from "@shared/dataExportEvents";
import { useToast } from "@/hooks/use-toast";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { PageContainer } from "@/components/layout/PageContainer";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Switch } from "@/components/ui/switch";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui/tabs";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Share2, Plus, Trash2, Play, CheckCircle2, XCircle, Loader2 } from "lucide-react";

/* ─── Types ─────────────────────────────────────────────────── */

interface Webhook {
  id: string;
  tenant_id: string;
  name: string;
  url: string;
  secret: string | null;
  format: "json" | "cef" | "leef";
  events: string[];
  enabled: boolean;
  created_at: string;
}

interface HecConfig {
  id: string;
  tenant_id: string;
  splunk_url: string;
  index_name: string;
  source_type: string;
  enabled: boolean;
  created_at: string;
}

interface TestResult {
  success: boolean;
  status: number;
  ms: number;
}

/* ─── Constants ─────────────────────────────────────────────── */

const AVAILABLE_EVENTS = [
  { id: "alert.created",   label: "Alert Created" },
  { id: "offense.created", label: "Offense Created" },
  { id: "log.critical",    label: "Log — Critical" },
  { id: "log.warning",     label: "Log — Warning" },
];
// Only the detection tap has a live publisher (shared/dataExportEvents.ts is the
// one truth for the server and this page). A webhook subscribed only to the
// others is skipped by the server; the picker says so, and so does the row.
const PUBLISHED_LABEL = AVAILABLE_EVENTS.find((e) => e.id === DETECTION_EVENT)?.label ?? DETECTION_EVENT;

const FORMAT_OPTIONS: Array<{ value: "json" | "cef" | "leef"; label: string }> = [
  { value: "json",  label: "JSON" },
  { value: "cef",   label: "CEF (Common Event Format)" },
  { value: "leef",  label: "LEEF (Log Event Extended Format)" },
];

/* ─── Add-Webhook Dialog ─────────────────────────────────────── */

interface AddWebhookDialogProps {
  open: boolean;
  onClose: () => void;
}

function AddWebhookDialog({ open, onClose }: AddWebhookDialogProps) {
  const { toast } = useToast();
  const [name, setName]     = useState("");
  const [url, setUrl]       = useState("");
  const [secret, setSecret] = useState("");
  const [format, setFormat] = useState<"json" | "cef" | "leef">("json");
  const [events, setEvents] = useState<string[]>([]);

  function reset() {
    setName(""); setUrl(""); setSecret(""); setFormat("json"); setEvents([]);
  }

  const createMutation = useMutation({
    mutationFn: (payload: {
      name: string;
      url: string;
      secret?: string;
      format: string;
      events: string[];
    }) => apiJson<{ webhook: Webhook }>("/api/data-export/webhooks", "POST", payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/data-export/webhooks"] });
      toast({ title: "Webhook created", description: "The webhook has been configured." });
      reset();
      onClose();
    },
    onError: (err: any) => {
      toast({ title: "Failed to create webhook", description: err.message, variant: "destructive" });
    },
  });

  function toggleEvent(eventId: string) {
    setEvents((prev) =>
      prev.includes(eventId) ? prev.filter((e) => e !== eventId) : [...prev, eventId],
    );
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !url.trim()) {
      toast({ title: "Validation error", description: "Name and URL are required.", variant: "destructive" });
      return;
    }
    createMutation.mutate({ name, url, secret: secret || undefined, format, events });
  }

  return (
    <Dialog open={open} onOpenChange={(v) => { if (!v) { reset(); onClose(); } }}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="text-foreground">Add Webhook</DialogTitle>
        </DialogHeader>
        <form onSubmit={handleSubmit} className="space-y-4 mt-2">
          <div className="space-y-1">
            <Label htmlFor="wh-name" className="text-foreground/80">Name</Label>
            <Input
              id="wh-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="My SIEM Webhook"
             
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="wh-url" className="text-foreground/80">URL</Label>
            <Input
              id="wh-url"
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com/webhook"
             
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="wh-secret" className="text-foreground/80">Secret (optional)</Label>
            <Input
              id="wh-secret"
              type="password"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder="HMAC signing secret"
             
            />
          </div>
          <div className="space-y-1">
            <Label className="text-foreground/80">Format</Label>
            <Select value={format} onValueChange={(v) => setFormat(v as "json" | "cef" | "leef")}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {FORMAT_OPTIONS.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value} className="focus:bg-accent">
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-2">
            <Label className="text-foreground/80">Events</Label>
            <p className="text-xs text-muted-foreground">Leave all unchecked to receive every published event.</p>
            <div className="grid grid-cols-2 gap-2">
              {AVAILABLE_EVENTS.map((ev) => (
                <div key={ev.id} className="flex items-center gap-2">
                  <Checkbox
                    id={`ev-${ev.id}`}
                    checked={events.includes(ev.id)}
                    onCheckedChange={() => toggleEvent(ev.id)}
                    className="border-border"
                  />
                  <Label htmlFor={`ev-${ev.id}`} className="text-foreground/80 font-normal cursor-pointer">
                    {ev.label}
                    {UNWIRED_EVENTS.has(ev.id) && <span className="ml-1 text-xs text-muted-foreground">(not published yet)</span>}
                  </Label>
                </div>
              ))}
            </div>
            {events.length > 0 && !webhookIsWired(events) && (
              <p className="text-xs text-amber-600 dark:text-amber-400" data-testid="webhook-events-unwired">
                This webhook would receive nothing: only {PUBLISHED_LABEL} is published today. Tick it too, or leave every event unchecked.
              </p>
            )}
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button
              type="button"
              variant="ghost"
              onClick={() => { reset(); onClose(); }}
              className="text-muted-foreground hover:text-foreground"
            >
              Cancel
            </Button>
            <Button
              type="submit"
              disabled={createMutation.isPending}
              className="bg-cyan-600 hover:bg-cyan-500 text-zinc-50"
            >
              {createMutation.isPending ? (
                <><Loader2 className="h-4 w-4 mr-2 animate-spin" />Creating…</>
              ) : "Create Webhook"}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/* ─── Webhooks Tab ───────────────────────────────────────────── */

function WebhooksTab() {
  const { toast } = useToast();
  const [showAddDialog, setShowAddDialog] = useState(false);
  const [testingId, setTestingId]         = useState<string | null>(null);

  const { data, isLoading, isError: webhooksError } = useQuery<{ webhooks: Webhook[] }>({
    queryKey: ["/api/data-export/webhooks"],
  });

  const webhooks = data?.webhooks ?? [];

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      apiJson<{ webhook: Webhook }>(`/api/data-export/webhooks/${id}`, "PUT", { enabled }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/data-export/webhooks"] });
    },
    onError: (err: any) => {
      toast({ title: "Update failed", description: err.message, variant: "destructive" });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson<null>(`/api/data-export/webhooks/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/data-export/webhooks"] });
      toast({ title: "Webhook deleted" });
    },
    onError: (err: any) => {
      toast({ title: "Delete failed", description: err.message, variant: "destructive" });
    },
  });

  async function handleTest(webhook: Webhook) {
    setTestingId(webhook.id);
    try {
      const result = await apiJson<TestResult>(
        `/api/data-export/webhooks/${webhook.id}/test`,
        "POST",
      );
      if (result.success) {
        toast({
          title: "Webhook test succeeded",
          description: `HTTP ${result.status} — ${result.ms} ms`,
        });
      } else {
        toast({
          title: "Webhook test failed",
          description: `HTTP ${result.status} — ${result.ms} ms`,
          variant: "destructive",
        });
      }
    } catch (err: unknown) {
      toast({
        title: "Test request failed",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "destructive",
      });
    } finally {
      setTestingId(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold text-foreground">Webhooks</h2>
          <p className="text-sm text-muted-foreground">
            Push SIEM events to external HTTP endpoints in JSON, CEF, or LEEF format.
          </p>
        </div>
        <Button
          onClick={() => setShowAddDialog(true)}
          className="bg-cyan-600 hover:bg-cyan-500 text-zinc-50"
        >
          <Plus className="h-4 w-4 mr-2" />
          Add Webhook
        </Button>
      </div>

      <Card>
        <CardContent className="p-0">
          {webhooksError ? (
            <div className="flex items-center justify-center h-32 text-red-400">
              <XCircle className="h-6 w-6 mr-2" />
              Failed to load webhooks.
            </div>
          ) : isLoading ? (
            <div className="flex items-center justify-center h-32 text-muted-foreground">
              <Loader2 className="h-6 w-6 animate-spin mr-2" />
              Loading webhooks…
            </div>
          ) : webhooks.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-40 text-muted-foreground dark:text-muted-foreground gap-2">
              <Share2 className="h-8 w-8 opacity-40" />
              <p className="text-sm">No webhooks configured. Add one to get started.</p>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="border-border hover:bg-transparent">
                  <TableHead className="text-muted-foreground">Name</TableHead>
                  <TableHead className="text-muted-foreground">URL</TableHead>
                  <TableHead className="text-muted-foreground">Format</TableHead>
                  <TableHead className="text-muted-foreground">Events</TableHead>
                  <TableHead className="text-muted-foreground">Enabled</TableHead>
                  <TableHead className="text-muted-foreground text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {webhooks.map((wh) => (
                  <TableRow key={wh.id} className="border-border hover:bg-muted/40">
                    <TableCell className="text-foreground font-medium">{wh.name}</TableCell>
                    <TableCell className="text-muted-foreground max-w-[200px] truncate" title={wh.url}>
                      {wh.url}
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="border-border text-foreground/80 uppercase text-xs">
                        {wh.format}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1">
                        {(Array.isArray(wh.events) ? wh.events : []).length === 0 ? (
                          <span className="text-muted-foreground dark:text-muted-foreground text-xs">All events</span>
                        ) : (
                          (Array.isArray(wh.events) ? wh.events : []).map((ev) => (
                            <Badge
                              key={ev}
                              variant="secondary"
                              className="bg-muted text-foreground/80 text-xs"
                            >
                              {ev}
                            </Badge>
                          ))
                        )}
                        {!webhookIsWired(Array.isArray(wh.events) ? wh.events : []) && (
                          <Badge variant="destructive" className="text-xs" title={`Only ${PUBLISHED_LABEL} is published today, and this webhook is not subscribed to it.`} data-testid="webhook-receives-nothing">
                            receives nothing
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      <Switch
                        checked={wh.enabled}
                        onCheckedChange={(checked) =>
                          toggleMutation.mutate({ id: wh.id, enabled: checked })
                        }
                        className="data-[state=checked]:bg-cyan-600"
                      />
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-2">
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => handleTest(wh)}
                          disabled={testingId === wh.id}
                          className="text-muted-foreground hover:text-cyan-400 hover:bg-muted"
                          title="Send test payload"
                        >
                          {testingId === wh.id ? (
                            <Loader2 className="h-4 w-4 animate-spin" />
                          ) : (
                            <Play className="h-4 w-4" />
                          )}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => { if (confirm(`Delete webhook "${wh.name}"? This cannot be undone.`)) deleteMutation.mutate(wh.id); }}
                          disabled={deleteMutation.isPending && deleteMutation.variables === wh.id}
                          className="text-muted-foreground hover:text-red-400 hover:bg-muted"
                          title="Delete webhook"
                        >
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <AddWebhookDialog open={showAddDialog} onClose={() => setShowAddDialog(false)} />
    </div>
  );
}

/* ─── HEC Tab ────────────────────────────────────────────────── */

function HecTab() {
  const { toast } = useToast();

  const { data: configData, isLoading } = useQuery<{ config: HecConfig | null }>({
    queryKey: ["/api/data-export/hec/config"],
  });

  const existingConfig = configData?.config ?? null;

  const [splunkUrl, setSplunkUrl]   = useState("");
  const [hecToken, setHecToken]     = useState("");
  const [indexName, setIndexName]   = useState("main");
  const [sourceType, setSourceType] = useState("exsiem");
  const [lastTest, setLastTest]     = useState<TestResult | null>(null);
  const [testing, setTesting]       = useState(false);

  // Pre-fill fields once, when the config first loads. This was a setState during
  // render guarded by `splunkUrl === ""`, so clearing the Splunk URL field re-fired
  // it and snapped the user's edit back to the stored value. Keyed on the loaded
  // config id/url so it runs once per loaded config, not on every keystroke.
  useEffect(() => {
    if (existingConfig) {
      setSplunkUrl(existingConfig.splunk_url ?? "");
      setIndexName(existingConfig.index_name ?? "main");
      setSourceType(existingConfig.source_type ?? "exsiem");
    }
    // The dependency list is intentionally narrower than what the effect reads.
  }, [existingConfig?.splunk_url, existingConfig?.index_name, existingConfig?.source_type]);

  const saveMutation = useMutation({
    mutationFn: (payload: {
      splunkUrl: string;
      token: string;
      index: string;
      source: string;
    }) => apiJson<{ config: HecConfig }>("/api/data-export/hec/config", "POST", payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/data-export/hec/config"] });
      toast({ title: "HEC config saved", description: "Splunk HEC endpoint has been updated." });
    },
    onError: (err: any) => {
      toast({ title: "Failed to save HEC config", description: err.message, variant: "destructive" });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: () => apiJson<null>("/api/data-export/hec/config", "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/data-export/hec/config"] });
      setSplunkUrl(""); setHecToken(""); setIndexName("main"); setSourceType("exsiem"); setLastTest(null);
      toast({ title: "HEC config removed", description: "Event forwarding to Splunk has stopped." });
    },
    onError: (err: any) => {
      toast({ title: "Failed to remove HEC config", description: err.message, variant: "destructive" });
    },
  });

  async function handleTest() {
    setTesting(true);
    setLastTest(null);
    try {
      const result = await apiJson<TestResult>("/api/data-export/hec/test", "POST");
      setLastTest(result);
      if (result.success) {
        toast({ title: "HEC connection succeeded", description: `HTTP ${result.status} — ${result.ms} ms` });
      } else {
        toast({
          title: "HEC connection failed",
          description: `HTTP ${result.status} — ${result.ms} ms`,
          variant: "destructive",
        });
      }
    } catch (err: unknown) {
      toast({
        title: "HEC test failed",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "destructive",
      });
    } finally {
      setTesting(false);
    }
  }

  function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!splunkUrl.trim() || !hecToken.trim()) {
      toast({ title: "Validation error", description: "Splunk URL and HEC Token are required.", variant: "destructive" });
      return;
    }
    saveMutation.mutate({ splunkUrl, token: hecToken, index: indexName, source: sourceType });
  }

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold text-foreground">Splunk HEC</h2>
        <p className="text-sm text-muted-foreground">
          Forward SIEM events to a Splunk HTTP Event Collector endpoint.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-foreground text-base">Endpoint Configuration</CardTitle>
          <CardDescription className="text-muted-foreground">
            Configure your Splunk HEC endpoint and authentication token.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="flex items-center gap-2 text-muted-foreground h-24">
              <Loader2 className="h-5 w-5 animate-spin" />
              Loading configuration…
            </div>
          ) : (
            <form onSubmit={handleSave} className="space-y-4 max-w-lg">
              <div className="space-y-1">
                <Label htmlFor="hec-url" className="text-foreground/80">Splunk URL</Label>
                <Input
                  id="hec-url"
                  type="url"
                  value={splunkUrl}
                  onChange={(e) => setSplunkUrl(e.target.value)}
                  placeholder="https://splunk.example.com:8088"
                 
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="hec-token" className="text-foreground/80">HEC Token</Label>
                <Input
                  id="hec-token"
                  type="password"
                  value={hecToken}
                  onChange={(e) => setHecToken(e.target.value)}
                  placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                 
                />
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-1">
                  <Label htmlFor="hec-index" className="text-foreground/80">Index Name</Label>
                  <Input
                    id="hec-index"
                    value={indexName}
                    onChange={(e) => setIndexName(e.target.value)}
                    placeholder="main"
                   
                  />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="hec-source" className="text-foreground/80">Source Type</Label>
                  <Input
                    id="hec-source"
                    value={sourceType}
                    onChange={(e) => setSourceType(e.target.value)}
                    placeholder="exsiem"
                   
                  />
                </div>
              </div>

              {/* Last test status */}
              {lastTest !== null && (
                <div
                  className={`flex items-center gap-2 rounded-md border px-3 py-2 text-sm ${
                    lastTest.success
                      ? "border-emerald-700 bg-emerald-900/20 text-emerald-400"
                      : "border-red-700 bg-red-900/20 text-red-400"
                  }`}
                >
                  {lastTest.success ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                  ) : (
                    <XCircle className="h-4 w-4 shrink-0" />
                  )}
                  {lastTest.success ? "Connection succeeded" : "Connection failed"} — HTTP{" "}
                  {lastTest.status} in {lastTest.ms} ms
                </div>
              )}

              <div className="flex gap-2 pt-2">
                <Button
                  type="submit"
                  disabled={saveMutation.isPending}
                  className="bg-cyan-600 hover:bg-cyan-500 text-zinc-50"
                >
                  {saveMutation.isPending ? (
                    <><Loader2 className="h-4 w-4 mr-2 animate-spin" />Saving…</>
                  ) : "Save Config"}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  onClick={handleTest}
                  disabled={testing || !existingConfig}
                  
                  title={!existingConfig ? "Save a config first" : "Test HEC connectivity"}
                >
                  {testing ? (
                    <><Loader2 className="h-4 w-4 mr-2 animate-spin" />Testing…</>
                  ) : (
                    <><Play className="h-4 w-4 mr-2" />Test Connection</>
                  )}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    if (window.confirm("Remove the HEC config? Event forwarding to Splunk stops immediately.")) {
                      deleteMutation.mutate();
                    }
                  }}
                  disabled={deleteMutation.isPending || !existingConfig}
                  className="border-red-800 text-red-400 hover:bg-red-900/30 hover:text-red-300"
                  title={!existingConfig ? "No saved config" : "Stop forwarding and remove the config"}
                >
                  {deleteMutation.isPending ? (
                    <><Loader2 className="h-4 w-4 mr-2 animate-spin" />Removing…</>
                  ) : "Remove Config"}
                </Button>
              </div>
            </form>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

/* ─── Page ───────────────────────────────────────────────────── */

/* ─── OTLP Drains ────────────────────────────────────────────── */

interface OtlpDrain {
  id: string;
  tenant_id: string;
  name: string;
  endpoint: string;
  has_headers: boolean;
  min_severity: "info" | "low" | "medium" | "high" | "critical";
  enabled: boolean;
  created_at: string;
}

const SEVERITY_OPTIONS: Array<{ value: OtlpDrain["min_severity"]; label: string }> = [
  { value: "info",     label: "Info (all)" },
  { value: "low",      label: "Low" },
  { value: "medium",   label: "Medium" },
  { value: "high",     label: "High" },
  { value: "critical", label: "Critical" },
];

function AddOtlpDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { toast } = useToast();
  const [name, setName]             = useState("");
  const [endpoint, setEndpoint]     = useState("");
  const [headers, setHeaders]       = useState("");
  const [minSeverity, setMinSeverity] = useState<OtlpDrain["min_severity"]>("info");

  function reset() { setName(""); setEndpoint(""); setHeaders(""); setMinSeverity("info"); }

  const createMutation = useMutation({
    mutationFn: (payload: { name: string; endpoint: string; headers?: Record<string, string>; minSeverity: string }) =>
      apiJson<{ otlp: OtlpDrain }>("/api/data-export/otlp", "POST", payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/data-export/otlp"] });
      toast({ title: "OTLP drain created", description: "Detections will forward to this collector." });
      reset(); onClose();
    },
    onError: (err: any) => toast({ title: "Failed to create OTLP drain", description: err.message, variant: "destructive" }),
  });

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !endpoint.trim()) {
      toast({ title: "Validation error", description: "Name and endpoint are required.", variant: "destructive" });
      return;
    }
    let parsedHeaders: Record<string, string> | undefined;
    if (headers.trim()) {
      try {
        const obj = JSON.parse(headers);
        if (!obj || typeof obj !== "object" || Array.isArray(obj)) throw new Error("not an object");
        parsedHeaders = obj;
      } catch {
        toast({ title: "Invalid headers", description: 'Headers must be a JSON object, e.g. {"authorization":"Bearer …"}', variant: "destructive" });
        return;
      }
    }
    createMutation.mutate({ name, endpoint, headers: parsedHeaders, minSeverity });
  }

  return (
    <Dialog open={open} onOpenChange={(v) => { if (!v) { reset(); onClose(); } }}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="text-foreground">Add OTLP Drain</DialogTitle>
        </DialogHeader>
        <form onSubmit={handleSubmit} className="space-y-4 mt-2">
          <div className="space-y-1">
            <Label htmlFor="otlp-name" className="text-foreground/80">Name</Label>
            <Input id="otlp-name" value={name} onChange={(e) => setName(e.target.value)}
              placeholder="Grafana Cloud" />
          </div>
          <div className="space-y-1">
            <Label htmlFor="otlp-endpoint" className="text-foreground/80">OTLP logs endpoint</Label>
            <Input id="otlp-endpoint" type="url" value={endpoint} onChange={(e) => setEndpoint(e.target.value)}
              placeholder="https://collector.example.com/v1/logs" />
          </div>
          <div className="space-y-1">
            <Label htmlFor="otlp-headers" className="text-foreground/80">Headers (optional, JSON)</Label>
            <Textarea id="otlp-headers" value={headers} onChange={(e) => setHeaders(e.target.value)}
              placeholder={'{"authorization": "Bearer <token>"}'} rows={2}
              className="font-mono text-xs" />
            <p className="text-xs text-muted-foreground">Stored encrypted; never shown again after saving.</p>
          </div>
          <div className="space-y-1">
            <Label className="text-foreground/80">Minimum severity</Label>
            <Select value={minSeverity} onValueChange={(v) => setMinSeverity(v as OtlpDrain["min_severity"])}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                {SEVERITY_OPTIONS.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value} className="focus:bg-accent">{opt.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="ghost" onClick={() => { reset(); onClose(); }}
              className="text-muted-foreground hover:text-foreground">Cancel</Button>
            <Button type="submit" disabled={createMutation.isPending} className="bg-cyan-600 hover:bg-cyan-500 text-zinc-50">
              {createMutation.isPending ? (<><Loader2 className="h-4 w-4 mr-2 animate-spin" />Creating…</>) : "Create Drain"}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function OtlpTab() {
  const { toast } = useToast();
  const [showAddDialog, setShowAddDialog] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);

  const { data, isLoading, isError } = useQuery<{ otlp: OtlpDrain[] }>({ queryKey: ["/api/data-export/otlp"] });
  const drains = data?.otlp ?? [];

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      apiJson<{ otlp: OtlpDrain }>(`/api/data-export/otlp/${id}`, "PUT", { enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["/api/data-export/otlp"] }),
    onError: (err: any) => toast({ title: "Update failed", description: err.message, variant: "destructive" }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson<null>(`/api/data-export/otlp/${id}`, "DELETE"),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ["/api/data-export/otlp"] }); toast({ title: "OTLP drain deleted" }); },
    onError: (err: any) => toast({ title: "Delete failed", description: err.message, variant: "destructive" }),
  });

  async function handleTest(drain: OtlpDrain) {
    setTestingId(drain.id);
    try {
      const result = await apiJson<TestResult>(`/api/data-export/otlp/${drain.id}/test`, "POST");
      if (result.success) {
        toast({ title: "OTLP test succeeded", description: `Collector returned ${result.status} in ${result.ms}ms.` });
      } else {
        toast({ title: "OTLP test failed", description: `Status ${result.status} after ${result.ms}ms.`, variant: "destructive" });
      }
    } catch (err: any) {
      toast({ title: "OTLP test failed", description: err.message, variant: "destructive" });
    } finally {
      setTestingId(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold text-foreground">OTLP Drains</h2>
          <p className="text-sm text-muted-foreground">
            Forward detection alerts to an external OpenTelemetry collector as OTLP/HTTP logs.
          </p>
        </div>
        <Button onClick={() => setShowAddDialog(true)} className="bg-cyan-600 hover:bg-cyan-500 text-zinc-50">
          <Plus className="h-4 w-4 mr-2" />Add OTLP Drain
        </Button>
      </div>

      <Card>
        <CardContent className="p-0">
          {isError ? (
            <div className="flex items-center justify-center h-32 text-red-400"><XCircle className="h-6 w-6 mr-2" />Failed to load OTLP drains.</div>
          ) : isLoading ? (
            <div className="flex items-center justify-center h-32 text-muted-foreground"><Loader2 className="h-6 w-6 animate-spin mr-2" />Loading OTLP drains…</div>
          ) : drains.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-40 text-muted-foreground dark:text-muted-foreground gap-2">
              <Share2 className="h-8 w-8 opacity-40" />
              <p className="text-sm">No OTLP drains configured. Add one to forward detections to a collector.</p>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="border-border hover:bg-transparent">
                  <TableHead className="text-muted-foreground">Name</TableHead>
                  <TableHead className="text-muted-foreground">Endpoint</TableHead>
                  <TableHead className="text-muted-foreground">Min severity</TableHead>
                  <TableHead className="text-muted-foreground">Auth</TableHead>
                  <TableHead className="text-muted-foreground">Enabled</TableHead>
                  <TableHead className="text-muted-foreground text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {drains.map((d) => (
                  <TableRow key={d.id} className="border-border hover:bg-muted/40">
                    <TableCell className="text-foreground font-medium">{d.name}</TableCell>
                    <TableCell className="text-muted-foreground max-w-[220px] truncate" title={d.endpoint}>{d.endpoint}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className="border-border text-foreground/80 uppercase text-xs">{d.min_severity}</Badge>
                    </TableCell>
                    <TableCell>
                      {d.has_headers
                        ? <Badge variant="secondary" className="bg-muted text-foreground/80 text-xs">headers set</Badge>
                        : <span className="text-muted-foreground dark:text-muted-foreground text-xs">none</span>}
                    </TableCell>
                    <TableCell>
                      <Switch checked={d.enabled}
                        onCheckedChange={(checked) => toggleMutation.mutate({ id: d.id, enabled: checked })}
                        className="data-[state=checked]:bg-cyan-600" />
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-2">
                        <Button size="sm" variant="ghost" onClick={() => handleTest(d)} disabled={testingId === d.id}
                          className="text-muted-foreground hover:text-cyan-400 hover:bg-muted" title="Send test log">
                          {testingId === d.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => { if (confirm(`Delete OTLP drain "${d.name}"? This cannot be undone.`)) deleteMutation.mutate(d.id); }} disabled={deleteMutation.isPending && deleteMutation.variables === d.id}
                          className="text-muted-foreground hover:text-red-400 hover:bg-muted" title="Delete drain">
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <AddOtlpDialog open={showAddDialog} onClose={() => setShowAddDialog(false)} />
    </div>
  );
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function DataExportPage({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no shared page header, so there is nothing to leave out
  return (
    <RoleGuard minimum="admin" fallback="page">
    <PageContainer wide>
      <div className="flex items-center gap-3">
        <Share2 className="h-7 w-7 text-cyan-400" />
        <div>
          <h1 className="text-2xl font-bold text-foreground">Data Export</h1>
          <p className="text-muted-foreground text-sm">
            Webhook forwarding and Splunk HEC output for enterprise integrations.
          </p>
        </div>
      </div>

      <Tabs defaultValue="webhooks" className="space-y-4">
        <TabsList className="bg-muted border border-border">
          <TabsTrigger
            value="webhooks"
            className="data-[state=active]:bg-background data-[state=active]:text-foreground text-muted-foreground"
          >
            Webhooks
          </TabsTrigger>
          <TabsTrigger
            value="hec"
            className="data-[state=active]:bg-background data-[state=active]:text-foreground text-muted-foreground"
          >
            Splunk HEC
          </TabsTrigger>
          <TabsTrigger
            value="otlp"
            className="data-[state=active]:bg-background data-[state=active]:text-foreground text-muted-foreground"
          >
            OTLP Drains
          </TabsTrigger>
        </TabsList>

        <TabsContent value="webhooks">
          <WebhooksTab />
        </TabsContent>

        <TabsContent value="hec">
          <HecTab />
        </TabsContent>

        <TabsContent value="otlp">
          <OtlpTab />
        </TabsContent>
      </Tabs>
    </PageContainer>
    </RoleGuard>
  );
}
