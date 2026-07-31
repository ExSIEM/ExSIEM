import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation } from "@tanstack/react-query";
import { apiJson, queryClient } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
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
      <DialogContent className="sm:max-w-lg bg-[#0d1829] border-slate-700 text-slate-100">
        <DialogHeader>
          <DialogTitle className="text-slate-100">Add Webhook</DialogTitle>
        </DialogHeader>
        <form onSubmit={handleSubmit} className="space-y-4 mt-2">
          <div className="space-y-1">
            <Label htmlFor="wh-name" className="text-slate-300">Name</Label>
            <Input
              id="wh-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="My SIEM Webhook"
              className="bg-[#060e1a] border-slate-600 text-slate-100"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="wh-url" className="text-slate-300">URL</Label>
            <Input
              id="wh-url"
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com/webhook"
              className="bg-[#060e1a] border-slate-600 text-slate-100"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="wh-secret" className="text-slate-300">Secret (optional)</Label>
            <Input
              id="wh-secret"
              type="password"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder="HMAC signing secret"
              className="bg-[#060e1a] border-slate-600 text-slate-100"
            />
          </div>
          <div className="space-y-1">
            <Label className="text-slate-300">Format</Label>
            <Select value={format} onValueChange={(v) => setFormat(v as "json" | "cef" | "leef")}>
              <SelectTrigger className="bg-[#060e1a] border-slate-600 text-slate-100">
                <SelectValue />
              </SelectTrigger>
              <SelectContent className="bg-[#0d1829] border-slate-700 text-slate-100">
                {FORMAT_OPTIONS.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value} className="text-slate-100 focus:bg-slate-700">
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-2">
            <Label className="text-slate-300">Events</Label>
            <p className="text-xs text-slate-500">Leave all unchecked to receive every event.</p>
            <div className="grid grid-cols-2 gap-2">
              {AVAILABLE_EVENTS.map((ev) => (
                <div key={ev.id} className="flex items-center gap-2">
                  <Checkbox
                    id={`ev-${ev.id}`}
                    checked={events.includes(ev.id)}
                    onCheckedChange={() => toggleEvent(ev.id)}
                    className="border-slate-600"
                  />
                  <Label htmlFor={`ev-${ev.id}`} className="text-slate-300 font-normal cursor-pointer">
                    {ev.label}
                  </Label>
                </div>
              ))}
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button
              type="button"
              variant="ghost"
              onClick={() => { reset(); onClose(); }}
              className="text-slate-400 hover:text-slate-100"
            >
              Cancel
            </Button>
            <Button
              type="submit"
              disabled={createMutation.isPending}
              className="bg-cyan-600 hover:bg-cyan-500 text-white"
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
          <h2 className="text-lg font-semibold text-slate-100">Webhooks</h2>
          <p className="text-sm text-slate-400">
            Push SIEM events to external HTTP endpoints in JSON, CEF, or LEEF format.
          </p>
        </div>
        <Button
          onClick={() => setShowAddDialog(true)}
          className="bg-cyan-600 hover:bg-cyan-500 text-white"
        >
          <Plus className="h-4 w-4 mr-2" />
          Add Webhook
        </Button>
      </div>

      <Card className="bg-[#0d1829] border-slate-700">
        <CardContent className="p-0">
          {webhooksError ? (
            <div className="flex items-center justify-center h-32 text-red-400">
              <XCircle className="h-6 w-6 mr-2" />
              Failed to load webhooks.
            </div>
          ) : isLoading ? (
            <div className="flex items-center justify-center h-32 text-slate-400">
              <Loader2 className="h-6 w-6 animate-spin mr-2" />
              Loading webhooks…
            </div>
          ) : webhooks.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-40 text-slate-500 dark:text-slate-400 gap-2">
              <Share2 className="h-8 w-8 opacity-40" />
              <p className="text-sm">No webhooks configured. Add one to get started.</p>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="border-slate-700 hover:bg-transparent">
                  <TableHead className="text-slate-400">Name</TableHead>
                  <TableHead className="text-slate-400">URL</TableHead>
                  <TableHead className="text-slate-400">Format</TableHead>
                  <TableHead className="text-slate-400">Events</TableHead>
                  <TableHead className="text-slate-400">Enabled</TableHead>
                  <TableHead className="text-slate-400 text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {webhooks.map((wh) => (
                  <TableRow key={wh.id} className="border-slate-700 hover:bg-slate-800/30">
                    <TableCell className="text-slate-200 font-medium">{wh.name}</TableCell>
                    <TableCell className="text-slate-400 max-w-[200px] truncate" title={wh.url}>
                      {wh.url}
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="border-slate-600 text-slate-300 uppercase text-xs">
                        {wh.format}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1">
                        {(Array.isArray(wh.events) ? wh.events : []).length === 0 ? (
                          <span className="text-slate-400 dark:text-slate-400 text-xs">All events</span>
                        ) : (
                          (Array.isArray(wh.events) ? wh.events : []).map((ev) => (
                            <Badge
                              key={ev}
                              variant="secondary"
                              className="bg-slate-700 text-slate-300 text-xs"
                            >
                              {ev}
                            </Badge>
                          ))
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
                          className="text-slate-400 hover:text-cyan-400 hover:bg-slate-700"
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
                          onClick={() => deleteMutation.mutate(wh.id)}
                          disabled={deleteMutation.isPending}
                          className="text-slate-400 hover:text-red-400 hover:bg-slate-700"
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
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
        <h2 className="text-lg font-semibold text-slate-100">Splunk HEC</h2>
        <p className="text-sm text-slate-400">
          Forward SIEM events to a Splunk HTTP Event Collector endpoint.
        </p>
      </div>

      <Card className="bg-[#0d1829] border-slate-700">
        <CardHeader>
          <CardTitle className="text-slate-100 text-base">Endpoint Configuration</CardTitle>
          <CardDescription className="text-slate-400">
            Configure your Splunk HEC endpoint and authentication token.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="flex items-center gap-2 text-slate-400 h-24">
              <Loader2 className="h-5 w-5 animate-spin" />
              Loading configuration…
            </div>
          ) : (
            <form onSubmit={handleSave} className="space-y-4 max-w-lg">
              <div className="space-y-1">
                <Label htmlFor="hec-url" className="text-slate-300">Splunk URL</Label>
                <Input
                  id="hec-url"
                  type="url"
                  value={splunkUrl}
                  onChange={(e) => setSplunkUrl(e.target.value)}
                  placeholder="https://splunk.example.com:8088"
                  className="bg-[#060e1a] border-slate-600 text-slate-100"
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="hec-token" className="text-slate-300">HEC Token</Label>
                <Input
                  id="hec-token"
                  type="password"
                  value={hecToken}
                  onChange={(e) => setHecToken(e.target.value)}
                  placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                  className="bg-[#060e1a] border-slate-600 text-slate-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-1">
                  <Label htmlFor="hec-index" className="text-slate-300">Index Name</Label>
                  <Input
                    id="hec-index"
                    value={indexName}
                    onChange={(e) => setIndexName(e.target.value)}
                    placeholder="main"
                    className="bg-[#060e1a] border-slate-600 text-slate-100"
                  />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="hec-source" className="text-slate-300">Source Type</Label>
                  <Input
                    id="hec-source"
                    value={sourceType}
                    onChange={(e) => setSourceType(e.target.value)}
                    placeholder="exsiem"
                    className="bg-[#060e1a] border-slate-600 text-slate-100"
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
                  className="bg-cyan-600 hover:bg-cyan-500 text-white"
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
                  className="border-slate-600 text-slate-300 hover:bg-slate-700 hover:text-slate-100"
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
      <DialogContent className="sm:max-w-lg bg-[#0d1829] border-slate-700 text-slate-100">
        <DialogHeader>
          <DialogTitle className="text-slate-100">Add OTLP Drain</DialogTitle>
        </DialogHeader>
        <form onSubmit={handleSubmit} className="space-y-4 mt-2">
          <div className="space-y-1">
            <Label htmlFor="otlp-name" className="text-slate-300">Name</Label>
            <Input id="otlp-name" value={name} onChange={(e) => setName(e.target.value)}
              placeholder="Grafana Cloud" className="bg-[#060e1a] border-slate-600 text-slate-100" />
          </div>
          <div className="space-y-1">
            <Label htmlFor="otlp-endpoint" className="text-slate-300">OTLP logs endpoint</Label>
            <Input id="otlp-endpoint" type="url" value={endpoint} onChange={(e) => setEndpoint(e.target.value)}
              placeholder="https://collector.example.com/v1/logs" className="bg-[#060e1a] border-slate-600 text-slate-100" />
          </div>
          <div className="space-y-1">
            <Label htmlFor="otlp-headers" className="text-slate-300">Headers (optional, JSON)</Label>
            <Textarea id="otlp-headers" value={headers} onChange={(e) => setHeaders(e.target.value)}
              placeholder={'{"authorization": "Bearer <token>"}'} rows={2}
              className="bg-[#060e1a] border-slate-600 text-slate-100 font-mono text-xs" />
            <p className="text-xs text-slate-500">Stored encrypted; never shown again after saving.</p>
          </div>
          <div className="space-y-1">
            <Label className="text-slate-300">Minimum severity</Label>
            <Select value={minSeverity} onValueChange={(v) => setMinSeverity(v as OtlpDrain["min_severity"])}>
              <SelectTrigger className="bg-[#060e1a] border-slate-600 text-slate-100"><SelectValue /></SelectTrigger>
              <SelectContent className="bg-[#0d1829] border-slate-700 text-slate-100">
                {SEVERITY_OPTIONS.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value} className="text-slate-100 focus:bg-slate-700">{opt.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="ghost" onClick={() => { reset(); onClose(); }}
              className="text-slate-400 hover:text-slate-100">Cancel</Button>
            <Button type="submit" disabled={createMutation.isPending} className="bg-cyan-600 hover:bg-cyan-500 text-white">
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
          <h2 className="text-lg font-semibold text-slate-100">OTLP Drains</h2>
          <p className="text-sm text-slate-400">
            Forward detection alerts to an external OpenTelemetry collector as OTLP/HTTP logs.
          </p>
        </div>
        <Button onClick={() => setShowAddDialog(true)} className="bg-cyan-600 hover:bg-cyan-500 text-white">
          <Plus className="h-4 w-4 mr-2" />Add OTLP Drain
        </Button>
      </div>

      <Card className="bg-[#0d1829] border-slate-700">
        <CardContent className="p-0">
          {isError ? (
            <div className="flex items-center justify-center h-32 text-red-400"><XCircle className="h-6 w-6 mr-2" />Failed to load OTLP drains.</div>
          ) : isLoading ? (
            <div className="flex items-center justify-center h-32 text-slate-400"><Loader2 className="h-6 w-6 animate-spin mr-2" />Loading OTLP drains…</div>
          ) : drains.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-40 text-slate-500 dark:text-slate-400 gap-2">
              <Share2 className="h-8 w-8 opacity-40" />
              <p className="text-sm">No OTLP drains configured. Add one to forward detections to a collector.</p>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="border-slate-700 hover:bg-transparent">
                  <TableHead className="text-slate-400">Name</TableHead>
                  <TableHead className="text-slate-400">Endpoint</TableHead>
                  <TableHead className="text-slate-400">Min severity</TableHead>
                  <TableHead className="text-slate-400">Auth</TableHead>
                  <TableHead className="text-slate-400">Enabled</TableHead>
                  <TableHead className="text-slate-400 text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {drains.map((d) => (
                  <TableRow key={d.id} className="border-slate-700 hover:bg-slate-800/30">
                    <TableCell className="text-slate-200 font-medium">{d.name}</TableCell>
                    <TableCell className="text-slate-400 max-w-[220px] truncate" title={d.endpoint}>{d.endpoint}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className="border-slate-600 text-slate-300 uppercase text-xs">{d.min_severity}</Badge>
                    </TableCell>
                    <TableCell>
                      {d.has_headers
                        ? <Badge variant="secondary" className="bg-slate-700 text-slate-300 text-xs">headers set</Badge>
                        : <span className="text-slate-500 dark:text-slate-400 text-xs">none</span>}
                    </TableCell>
                    <TableCell>
                      <Switch checked={d.enabled}
                        onCheckedChange={(checked) => toggleMutation.mutate({ id: d.id, enabled: checked })}
                        className="data-[state=checked]:bg-cyan-600" />
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-2">
                        <Button size="sm" variant="ghost" onClick={() => handleTest(d)} disabled={testingId === d.id}
                          className="text-slate-400 hover:text-cyan-400 hover:bg-slate-700" title="Send test log">
                          {testingId === d.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => deleteMutation.mutate(d.id)} disabled={deleteMutation.isPending}
                          className="text-slate-400 hover:text-red-400 hover:bg-slate-700" title="Delete drain">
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

export default function DataExportPage() {
  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="p-6 space-y-6 min-h-screen bg-[#060e1a]">
      <div className="flex items-center gap-3">
        <Share2 className="h-7 w-7 text-cyan-400" />
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Data Export</h1>
          <p className="text-slate-400 text-sm">
            Webhook forwarding and Splunk HEC output for enterprise integrations.
          </p>
        </div>
      </div>

      <Tabs defaultValue="webhooks" className="space-y-4">
        <TabsList className="bg-[#0d1829] border border-slate-700">
          <TabsTrigger
            value="webhooks"
            className="data-[state=active]:bg-slate-700 data-[state=active]:text-slate-100 text-slate-400"
          >
            Webhooks
          </TabsTrigger>
          <TabsTrigger
            value="hec"
            className="data-[state=active]:bg-slate-700 data-[state=active]:text-slate-100 text-slate-400"
          >
            Splunk HEC
          </TabsTrigger>
          <TabsTrigger
            value="otlp"
            className="data-[state=active]:bg-slate-700 data-[state=active]:text-slate-100 text-slate-400"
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
    </div>
    </RoleGuard>
  );
}
