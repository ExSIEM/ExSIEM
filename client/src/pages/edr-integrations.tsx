import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Plug, RefreshCw, Play, Trash2, Settings, CheckCircle2, XCircle, Clock, Shield, Activity } from "lucide-react";

type Platform = "crowdstrike" | "sentinelone" | "ms_defender" | "aws_securityhub" | "okta" | "github_audit" | "cloudflare" | "duo" | "azure_entra" | "gcp_audit" | "palo_alto" | "splunk" | "carbon_black" | "elastic" | "qradar";

interface EdrCollector {
  id: string;
  name: string;
  platform: Platform;
  baseUrl: string | null;
  enabled: boolean;
  pollInterval: number;
  lastPolledAt: string | null;
  lastError: string | null;
  eventsCollected: number;
  extraConfig: Record<string, string>;
}

const PLATFORM_META: Record<Platform, {
  label: string; color: string;
  fields: { key: string; label: string; type?: string; placeholder?: string; extra?: boolean }[];
}> = {
  crowdstrike:     { label: "CrowdStrike Falcon",    color: "text-red-400",     fields: [{ key: "baseUrl", label: "Base URL", placeholder: "https://api.crowdstrike.com" }, { key: "clientId", label: "Client ID", placeholder: "OAuth2 Client ID" }, { key: "clientSecret", label: "Client Secret", type: "password", placeholder: "OAuth2 Client Secret" }] },
  sentinelone:     { label: "SentinelOne",            color: "text-purple-400",  fields: [{ key: "baseUrl", label: "Management URL", placeholder: "https://yoursite.sentinelone.net" }, { key: "apiToken", label: "API Token", type: "password", placeholder: "API Token" }] },
  ms_defender:     { label: "Microsoft Defender",     color: "text-blue-400",    fields: [{ key: "clientId", label: "App Client ID", placeholder: "Azure App (client) ID" }, { key: "clientSecret", label: "App Client Secret", type: "password" }, { key: "azureTenantId", label: "Azure Tenant ID", placeholder: "Azure tenant ID", extra: true }] },
  aws_securityhub: { label: "AWS Security Hub",       color: "text-orange-400",  fields: [{ key: "awsAccessKeyId", label: "Access Key ID", placeholder: "AKIA...", extra: true }, { key: "awsSecretAccessKey", label: "Secret Access Key", type: "password", extra: true }, { key: "awsRegion", label: "Region", placeholder: "us-east-1", extra: true }] },
  okta:            { label: "Okta System Log",         color: "text-sky-400",     fields: [{ key: "baseUrl", label: "Okta Domain", placeholder: "https://yourorg.okta.com" }, { key: "apiToken", label: "API Token", type: "password" }] },
  github_audit:    { label: "GitHub Audit Log",        color: "text-gray-300",    fields: [{ key: "apiToken", label: "Personal Access Token", type: "password", placeholder: "github_pat_..." }, { key: "githubOrg", label: "Organization", placeholder: "your-org", extra: true }] },
  cloudflare:      { label: "Cloudflare",              color: "text-yellow-400",  fields: [{ key: "apiToken", label: "API Token", type: "password" }, { key: "zoneId", label: "Zone ID", extra: true }] },
  duo:             { label: "Duo Security",            color: "text-green-400",   fields: [{ key: "baseUrl", label: "API Hostname", placeholder: "https://api-XXXXXXXX.duosecurity.com" }, { key: "clientId", label: "Integration Key (ikey)", placeholder: "DIxxxxxxxxxx" }, { key: "clientSecret", label: "Secret Key (skey)", type: "password", placeholder: "Secret key" }] },
  azure_entra:     { label: "Azure Entra ID",          color: "text-blue-300",    fields: [{ key: "clientId", label: "App Client ID", placeholder: "Azure App (client) ID" }, { key: "clientSecret", label: "App Client Secret", type: "password" }, { key: "azureTenantId", label: "Azure Tenant ID", placeholder: "Azure tenant ID", extra: true }] },
  gcp_audit:       { label: "GCP Cloud Audit Logs",    color: "text-cyan-400",    fields: [{ key: "apiToken", label: "Bearer Access Token", type: "password", placeholder: "ya29...." }, { key: "gcpProjectId", label: "Project ID", placeholder: "my-project-id", extra: true }] },
  palo_alto:       { label: "Palo Alto Cortex XDR",   color: "text-orange-300",  fields: [{ key: "baseUrl", label: "API URL", placeholder: "https://api.xdr.us.paloaltonetworks.com" }, { key: "clientId", label: "API Key ID", placeholder: "Numeric key ID" }, { key: "apiToken", label: "API Key", type: "password", placeholder: "Cortex XDR API key" }] },
  splunk:          { label: "Splunk Enterprise/Cloud", color: "text-green-300",   fields: [{ key: "baseUrl", label: "Splunk URL", placeholder: "https://splunk.example.com:8089" }, { key: "apiToken", label: "API Token", type: "password", placeholder: "Splunk REST API token" }, { key: "splunkSearch", label: "Search Query", placeholder: "search index=main earliest=-5m | head 200", extra: true }] },
  carbon_black:    { label: "VMware Carbon Black",     color: "text-teal-400",    fields: [{ key: "baseUrl", label: "CB Cloud URL", placeholder: "https://defense.conferdeploy.net" }, { key: "clientId", label: "Org Key", placeholder: "CB organization key" }, { key: "apiToken", label: "API Token", type: "password", placeholder: "Carbon Black API token" }] },
  elastic:         { label: "Elasticsearch / Elastic", color: "text-yellow-300",  fields: [{ key: "baseUrl", label: "Elasticsearch URL", placeholder: "https://elastic.example.com:9200" }, { key: "apiToken", label: "API Key", type: "password", placeholder: "Elasticsearch API key" }, { key: "elasticIndex", label: "Index Pattern", placeholder: "logs-* or security-*", extra: true }] },
  qradar:          { label: "IBM QRadar",              color: "text-indigo-400",  fields: [{ key: "baseUrl", label: "QRadar URL", placeholder: "https://qradar.example.com" }, { key: "apiToken", label: "API Token", type: "password", placeholder: "QRadar SEC token" }] },
};

const ALL_PLATFORMS = Object.keys(PLATFORM_META) as Platform[];

export default function EdrIntegrations() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<Record<string, string>>({});
  const [formPlatform, setFormPlatform] = useState<Platform>("crowdstrike");
  const [testResults, setTestResults] = useState<Record<string, { ok: boolean; msg: string }>>({});

  const { data: collectors = [], isLoading, isError: collectorsError } = useQuery<EdrCollector[]>({
    queryKey: ["/api/edr-collectors"],
    queryFn: () => apiJson("/api/edr-collectors"),
    refetchInterval: 60_000,
  });

  const createMut = useMutation({
    mutationFn: (body: Record<string, unknown>) => apiJson<EdrCollector>("/api/edr-collectors", "POST", body),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ["/api/edr-collectors"] }); setDialogOpen(false); toast({ title: "Integration added" }); },
    onError: (e: any) => toast({ title: "Error", description: e?.message, variant: "destructive" }),
  });

  const updateMut = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) => apiJson<EdrCollector>(`/api/edr-collectors/${id}`, "PUT", body),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ["/api/edr-collectors"] }); setDialogOpen(false); toast({ title: "Integration updated" }); },
    onError: (e: any) => toast({ title: "Error", description: e?.message, variant: "destructive" }),
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => apiJson(`/api/edr-collectors/${id}`, "DELETE"),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ["/api/edr-collectors"] }); toast({ title: "Removed" }); },
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Failed to remove integration", variant: "destructive" }),
  });

  const toggleMut = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => apiJson(`/api/edr-collectors/${id}`, "PUT", { enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["/api/edr-collectors"] }),
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Failed to toggle integration", variant: "destructive" }),
  });

  const pollMut = useMutation({
    mutationFn: (id: string) => apiJson<{ eventsIngested: number }>(`/api/edr-collectors/${id}/poll`, "POST"),
    onSuccess: (data) => { queryClient.invalidateQueries({ queryKey: ["/api/edr-collectors"] }); toast({ title: "Poll complete", description: `${data.eventsIngested} events ingested` }); },
    onError: (e: any) => toast({ title: "Poll failed", description: e?.message, variant: "destructive" }),
  });

  function openCreate(platform?: Platform) {
    const p = platform ?? "crowdstrike";
    setEditingId(null); setFormPlatform(p);
    setForm({ name: PLATFORM_META[p].label, pollInterval: "120" });
    setDialogOpen(true);
  }

  function openEdit(c: EdrCollector) {
    setEditingId(c.id); setFormPlatform(c.platform);
    setForm({ name: c.name, baseUrl: c.baseUrl ?? "", pollInterval: String(c.pollInterval), ...(c.extraConfig ?? {}) });
    setDialogOpen(true);
  }

  async function handleTest(id: string) {
    setTestResults(p => ({ ...p, [id]: { ok: false, msg: "Testing…" } }));
    try {
      const r = await apiJson<{ success: boolean; message: string }>(`/api/edr-collectors/${id}/test`, "POST");
      setTestResults(p => ({ ...p, [id]: { ok: r.success, msg: r.message } }));
    } catch (e: any) {
      setTestResults(p => ({ ...p, [id]: { ok: false, msg: e?.message ?? "Failed" } }));
    }
  }

  function handleSave() {
    const meta = PLATFORM_META[formPlatform];
    const extraConfig: Record<string, string> = {};
    const body: Record<string, unknown> = { name: form.name, platform: formPlatform, pollInterval: Number(form.pollInterval ?? 120), enabled: true };
    for (const f of meta.fields) {
      const val = form[f.key];
      if (!val) continue;
      if (f.extra) { extraConfig[f.key] = val; } else { (body as Record<string, unknown>)[f.key] = val; }
    }
    body.extraConfig = extraConfig;
    if (editingId) updateMut.mutate({ id: editingId, body }); else createMut.mutate(body);
  }

  const configuredPlatforms = new Set(collectors.map(c => c.platform));

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <Plug className="h-6 w-6 text-cyan-400" /> EDR &amp; Cloud Integrations
          </h1>
          <p className="text-sm text-gray-400 mt-1">Pull events directly from CrowdStrike, SentinelOne, Defender, AWS, Okta, GitHub, Cloudflare, Duo, Azure Entra ID, GCP, Palo Alto, Splunk, Carbon Black, Elasticsearch, and QRadar</p>
        </div>
        <Button onClick={() => openCreate()} className="bg-cyan-700 hover:bg-cyan-600 text-white">
          <Plug className="h-4 w-4 mr-2" /> Add Integration
        </Button>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-3">
        {ALL_PLATFORMS.map(platform => {
          const meta = PLATFORM_META[platform];
          const configured = collectors.filter(c => c.platform === platform);
          const active = configured.filter(c => c.enabled);
          return (
            <Card key={platform} className={`bg-gray-900 border-gray-800 cursor-pointer hover:border-gray-600 transition-colors ${configuredPlatforms.has(platform) ? "border-gray-700" : ""}`}
              onClick={() => configured.length > 0 ? openEdit(configured[0]) : openCreate(platform)}>
              <CardContent className="p-4">
                <div className="flex items-start justify-between mb-2">
                  <Shield className={`h-5 w-5 ${meta.color}`} />
                  {active.length > 0 ? <CheckCircle2 className="h-4 w-4 text-green-400" /> : configured.length > 0 ? <XCircle className="h-4 w-4 text-yellow-500" /> : <div className="h-4 w-4 rounded-full border border-gray-700" />}
                </div>
                <p className="text-sm font-medium text-white leading-tight">{meta.label}</p>
                {configured.length > 0
                  ? <p className="text-xs text-gray-400 mt-1">{configured.reduce((s, c) => s + c.eventsCollected, 0).toLocaleString()} events</p>
                  : <p className="text-xs text-gray-600 mt-1">Click to configure</p>}
              </CardContent>
            </Card>
          );
        })}
      </div>

      {collectors.length > 0 && (
        <div className="space-y-3">
          <h2 className="text-xs font-semibold text-gray-500 uppercase tracking-wider">Configured</h2>
          {collectors.map(c => {
            const meta = PLATFORM_META[c.platform] ?? { label: c.platform, color: "text-gray-400" };
            const test = testResults[c.id];
            return (
              <Card key={c.id} className="bg-gray-900 border-gray-800">
                <CardContent className="p-4 flex items-center gap-3 flex-wrap">
                  <Shield className={`h-4 w-4 ${meta.color} shrink-0`} />
                  <div className="flex-1 min-w-0">
                    <p className="text-sm font-medium text-white truncate">{c.name}</p>
                    <p className="text-xs text-gray-500">{meta.label} · every {c.pollInterval}s</p>
                    {c.lastError && <p className="text-xs text-red-400 truncate mt-0.5">⚠ {c.lastError}</p>}
                  </div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <Badge className="bg-gray-800 text-gray-300 border-gray-700 text-xs"><Activity className="h-3 w-3 mr-1" />{c.eventsCollected.toLocaleString()}</Badge>
                    {c.lastPolledAt && !isNaN(new Date(c.lastPolledAt).getTime()) && <Badge className="bg-gray-800 text-gray-400 border-gray-700 text-xs"><Clock className="h-3 w-3 mr-1" />{new Date(c.lastPolledAt).toLocaleTimeString()}</Badge>}
                    {test && <Badge className={`text-xs ${test.ok ? "bg-green-900/40 text-green-400 border-green-800" : "bg-red-900/40 text-red-400 border-red-800"}`}>{test.msg.slice(0, 30)}</Badge>}
                  </div>
                  <Switch checked={c.enabled} onCheckedChange={v => toggleMut.mutate({ id: c.id, enabled: v })} />
                  <div className="flex gap-1">
                    <Button size="icon" variant="ghost" className="h-7 w-7 text-gray-400 hover:text-green-400" title="Test" onClick={() => handleTest(c.id)}><CheckCircle2 className="h-3.5 w-3.5" /></Button>
                    <Button size="icon" variant="ghost" className="h-7 w-7 text-gray-400 hover:text-cyan-400" title="Poll now" onClick={() => pollMut.mutate(c.id)} disabled={pollMut.isPending}><Play className="h-3.5 w-3.5" /></Button>
                    <Button size="icon" variant="ghost" className="h-7 w-7 text-gray-400 hover:text-white" title="Edit" onClick={() => openEdit(c)}><Settings className="h-3.5 w-3.5" /></Button>
                    <Button size="icon" variant="ghost" className="h-7 w-7 text-gray-400 hover:text-red-400" title="Delete" onClick={() => { if (confirm("Delete?")) deleteMut.mutate(c.id); }}><Trash2 className="h-3.5 w-3.5" /></Button>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      {collectorsError && (
        <div className="flex items-center justify-center py-12 text-red-400">
          <XCircle className="h-6 w-6 mr-2" />
          Failed to load integrations.
        </div>
      )}

      {isLoading && <div className="text-center py-12 text-gray-500">Loading…</div>}
      {!isLoading && collectors.length === 0 && (
        <Card className="bg-gray-900 border-gray-800">
          <CardContent className="py-12 text-center">
            <Plug className="h-12 w-12 mx-auto mb-4 text-gray-700" />
            <p className="text-gray-300 font-medium mb-1">No integrations configured</p>
            <p className="text-sm text-gray-500 mb-4">Click any platform card above to get started.</p>
          </CardContent>
        </Card>
      )}

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="bg-gray-900 border-gray-800 text-white max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Shield className={`h-4 w-4 ${PLATFORM_META[formPlatform]?.color ?? "text-gray-400"}`} />
              {editingId ? "Edit Integration" : `Add ${PLATFORM_META[formPlatform]?.label ?? "Integration"}`}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-3 py-2">
            {!editingId && (
              <div className="space-y-1">
                <Label className="text-gray-300 text-xs">Platform</Label>
                <Select value={formPlatform} onValueChange={v => { const p = v as Platform; setFormPlatform(p); setForm(prev => ({ ...prev, name: PLATFORM_META[p].label })); }}>
                  <SelectTrigger className="bg-gray-800 border-gray-700 text-white"><SelectValue /></SelectTrigger>
                  <SelectContent className="bg-gray-800 border-gray-700">
                    {ALL_PLATFORMS.map(p => <SelectItem key={p} value={p} className="text-white hover:bg-gray-700">{PLATFORM_META[p].label}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
            )}
            <div className="space-y-1">
              <Label className="text-gray-300 text-xs">Display Name</Label>
              <Input value={form.name ?? ""} onChange={e => setForm(p => ({ ...p, name: e.target.value }))} placeholder="e.g. Production CrowdStrike" className="bg-gray-800 border-gray-700 text-white" />
            </div>
            {PLATFORM_META[formPlatform]?.fields.map(f => (
              <div key={f.key} className="space-y-1">
                <Label className="text-gray-300 text-xs">{f.label}</Label>
                <Input type={f.type ?? "text"} value={form[f.key] ?? ""} onChange={e => setForm(p => ({ ...p, [f.key]: e.target.value }))} placeholder={f.placeholder ?? ""} className="bg-gray-800 border-gray-700 text-white" />
              </div>
            ))}
            <div className="space-y-1">
              <Label className="text-gray-300 text-xs">Poll Interval (seconds)</Label>
              <Input type="number" min={30} max={3600} value={form.pollInterval ?? "120"} onChange={e => setForm(p => ({ ...p, pollInterval: e.target.value }))} className="bg-gray-800 border-gray-700 text-white" />
            </div>
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setDialogOpen(false)} className="text-gray-400">Cancel</Button>
            <Button onClick={handleSave} disabled={createMut.isPending || updateMut.isPending} className="bg-cyan-700 hover:bg-cyan-600 text-white">
              {(createMut.isPending || updateMut.isPending) ? <RefreshCw className="h-4 w-4 animate-spin" /> : editingId ? "Save" : "Add Integration"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
    </RoleGuard>
  );
}
