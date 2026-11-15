import { useState, useEffect, useMemo } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";
import { apiJson, queryClient } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { useToast } from "@/hooks/use-toast";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { PageContainer } from "@/components/layout/PageContainer";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Textarea } from "@/components/ui/textarea";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from "@/components/ui/dialog";
import {
  Key, Plus, Trash2, Copy, Check, ArrowLeft, AlertTriangle, RefreshCw, ShieldCheck,
  Clock, Activity, Network, RotateCw, Pencil, Info, Search,
} from "lucide-react";
import { useExternalAddress } from "@/hooks/useExternalAddress";
import { ExternalAddressNotice } from "@/components/ExternalAddressNotice";
import { formatDate, formatNumber } from "@/lib/clock";

// ── Types ─────────────────────────────────────────────────────────────────────
interface ApiKey {
  id: string;
  name: string;
  description: string | null;
  keyPrefix: string;
  scopes: string[];
  allowedIps: string[];
  rateLimitPerMin: number | null;
  createdAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  usageCount: number;
  expiresAt: string | null;
  isActive: boolean;
  revokedAt: string | null;
  rotatedFromId: string | null;
  userId: string;
}
interface Scope { id: string; label: string; description: string; group: string; }

// ── Helpers ─────────────────────────────────────────────────────────────────────
const DAY = 86400_000;
function keyStatus(k: ApiKey): { label: string; tone: "green" | "amber" | "red" | "gray"; warn?: string } {
  if (k.revokedAt) return { label: "Revoked", tone: "red" };
  if (!k.isActive) return { label: "Disabled", tone: "gray" };
  if (k.expiresAt) {
    const ms = new Date(k.expiresAt).getTime() - Date.now();
    if (ms <= 0) return { label: "Expired", tone: "red" };
    if (ms <= 7 * DAY) return { label: "Active", tone: "amber", warn: `Expires in ${Math.ceil(ms / DAY)}d` };
  }
  return { label: "Active", tone: "green" };
}
function rel(ts: string | null): string {
  if (!ts) return "Never";
  const d = new Date(ts).getTime();
  if (isNaN(d)) return "—";
  const s = Math.floor((Date.now() - d) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)}d ago`;
  return formatDate(ts);
}
const toneClass: Record<string, string> = {
  green: "bg-green-100 text-green-700 dark:bg-green-950/30 dark:text-green-400 border-green-500/30",
  amber: "bg-amber-100 text-amber-700 dark:bg-amber-950/30 dark:text-amber-400 border-amber-500/30",
  red: "bg-red-100 text-red-700 dark:bg-red-950/30 dark:text-red-400 border-red-500/30",
  gray: "bg-muted text-muted-foreground border-border",
};

// ── Scope picker (grouped, with descriptions) ─────────────────────────────────
function ScopePicker({ scopes, selected, onToggle }: { scopes: Scope[]; selected: string[]; onToggle: (id: string) => void; }) {
  const [filter, setFilter] = useState("");
  const groups = useMemo(() => {
    const f = filter.trim().toLowerCase();
    const byGroup: Record<string, Scope[]> = {};
    for (const s of scopes) {
      if (f && !(`${s.id} ${s.label} ${s.description}`.toLowerCase().includes(f))) continue;
      (byGroup[s.group] = byGroup[s.group] || []).push(s);
    }
    return byGroup;
  }, [scopes, filter]);
  const adminSelected = selected.includes("admin");
  return (
    <div className="space-y-3" data-testid="scope-picker">
      <div className="relative">
        <Search className="h-4 w-4 absolute left-2.5 top-2.5 text-muted-foreground" />
        <Input placeholder="Filter permissions…" value={filter} onChange={(e) => setFilter(e.target.value)} className="pl-8 h-9" />
      </div>
      {selected.length === 0 && (
        <p className="text-xs text-amber-600 dark:text-amber-400 flex items-center gap-1">
          <Info className="h-3.5 w-3.5" /> No scopes selected — the key inherits the owner's full permissions. Choose scopes for least privilege.
        </p>
      )}
      <div className="max-h-72 overflow-y-auto space-y-4 pr-1">
        {Object.keys(groups).sort().map((g) => (
          <div key={g}>
            <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mb-1.5">{g}</p>
            <div className="space-y-1.5">
              {groups[g].map((s) => {
                const isAdmin = s.id === "admin";
                const checked = selected.includes(s.id) || (adminSelected && !isAdmin);
                return (
                  <label key={s.id} htmlFor={`sc-${s.id}`}
                    className={`flex items-start gap-2.5 p-2 rounded-md border cursor-pointer transition-colors ${
                      selected.includes(s.id) ? "border-cyan-500/50 bg-cyan-50 dark:bg-cyan-950/20" : "border-transparent hover:bg-muted/50"
                    } ${adminSelected && !isAdmin ? "opacity-60" : ""}`}>
                    <Checkbox id={`sc-${s.id}`} checked={checked} disabled={adminSelected && !isAdmin}
                      onCheckedChange={() => onToggle(s.id)} className="mt-0.5" />
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-medium text-foreground">{s.label}</span>
                        <code className="text-[11px] text-muted-foreground font-mono">{s.id}</code>
                      </div>
                      <p className="text-xs text-muted-foreground">{s.description}</p>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────
/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function ApiKeys({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no shared page header, so there is nothing to leave out
  const { user } = useAuth();
  const { toast } = useToast();

  const [createOpen, setCreateOpen] = useState(false);
  const [editKey, setEditKey] = useState<ApiKey | null>(null);
  const [rotateKey, setRotateKey] = useState<ApiKey | null>(null);
  const [revealKey, setRevealKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  // create/edit form state
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [selectedScopes, setSelectedScopes] = useState<string[]>([]);
  const [expiresAt, setExpiresAt] = useState("");
  const [allowedIps, setAllowedIps] = useState("");
  const [rateLimit, setRateLimit] = useState("");
  const [graceHours, setGraceHours] = useState("0");

  useEffect(() => { if (!copied) return; const t = setTimeout(() => setCopied(false), 2000); return () => clearTimeout(t); }, [copied]);

  const { data: keys, isLoading, isError } = useQuery<ApiKey[]>({ queryKey: ["/api/api-keys"] });
  const { data: scopes } = useQuery<Scope[]>({ queryKey: ["/api/api-keys/scopes"] });

  const resetForm = () => { setName(""); setDescription(""); setSelectedScopes([]); setExpiresAt(""); setAllowedIps(""); setRateLimit(""); };
  const parseIps = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

  const handleErr = (error: any) => toast({ title: "Error", description: error?.message || "Operation failed", variant: "destructive" });

  const createMutation = useMutation({
    mutationFn: (body: any) => apiJson<ApiKey & { rawKey: string }>("/api/api-keys", "POST", body),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["/api/api-keys"] });
      setCreateOpen(false); resetForm(); setRevealKey(data.rawKey);
      toast({ title: "API key created", description: "Copy the key now — it can't be shown again." });
    },
    onError: handleErr,
  });
  const updateMutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: any }) => apiJson<ApiKey>(`/api/api-keys/${id}`, "PATCH", body),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ["/api/api-keys"] }); setEditKey(null); toast({ title: "API key updated" }); },
    onError: handleErr,
  });
  const rotateMutation = useMutation({
    mutationFn: ({ id, graceHours }: { id: string; graceHours: number }) => apiJson<ApiKey & { rawKey: string }>(`/api/api-keys/${id}/rotate`, "POST", { graceHours }),
    onSuccess: (data) => { queryClient.invalidateQueries({ queryKey: ["/api/api-keys"] }); setRotateKey(null); setRevealKey(data.rawKey); toast({ title: "API key rotated", description: "A new secret was issued. Copy it now." }); },
    onError: handleErr,
  });
  const revokeMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/api-keys/${id}`, "DELETE"),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ["/api/api-keys"] }); toast({ title: "API key revoked" }); },
    onError: handleErr,
  });

  const openEdit = (k: ApiKey) => {
    setEditKey(k); setName(k.name); setDescription(k.description ?? "");
    setSelectedScopes(k.scopes ?? []); setExpiresAt(k.expiresAt ? k.expiresAt.slice(0, 10) : "");
    setAllowedIps((k.allowedIps ?? []).join("\n")); setRateLimit(k.rateLimitPerMin ? String(k.rateLimitPerMin) : "");
  };
  const toggleScope = (id: string) => setSelectedScopes((p) => p.includes(id) ? p.filter((s) => s !== id) : [...p, id]);

  const submitCreate = () => {
    if (!name.trim()) { toast({ title: "Name required", variant: "destructive" }); return; }
    createMutation.mutate({
      name: name.trim(), description: description.trim() || undefined,
      scopes: selectedScopes, allowedIps: parseIps(allowedIps),
      ...(expiresAt ? { expiresAt: new Date(expiresAt).toISOString() } : {}),
      ...(rateLimit ? { rateLimitPerMin: Number(rateLimit) } : {}),
    });
  };
  const submitEdit = () => {
    if (!editKey) return;
    updateMutation.mutate({ id: editKey.id, body: {
      name: name.trim(), description: description.trim() || null,
      scopes: selectedScopes, allowedIps: parseIps(allowedIps),
      expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
      rateLimitPerMin: rateLimit ? Number(rateLimit) : null,
    }});
  };

  const copyKey = async (val: string) => { const ok = await copyText(val); if (!ok) { toast({ title: "Failed to copy", variant: "destructive" }); return; } setCopied(true); toast({ title: "Copied to clipboard" }); };

  const stats = useMemo(() => {
    const list = keys ?? [];
    return {
      total: list.length,
      active: list.filter((k) => keyStatus(k).label === "Active").length,
      expiring: list.filter((k) => keyStatus(k).warn).length,
      revoked: list.filter((k) => k.revokedAt || keyStatus(k).label === "Expired").length,
    };
  }, [keys]);

  // The address a SCRIPT will call, which is not necessarily the one this
  // browser is pointed at. See client/src/hooks/useExternalAddress.ts.
  // Above the early return: a hook called after `if (!user) return null`
  // changes the hook count between renders once the user resolves, which is
  // the EXPANDED-V78-001 shape tests/offense-detail-hook-order flags.
  const address = useExternalAddress();
  if (!user) return null;
  const origin = address.origin || "https://your-exsiem";

  return (
    <RoleGuard minimum="analyst" fallback="page">
    <div>
      <div className="border-b border-border bg-background/80 backdrop-blur">
        <div className="container mx-auto px-6 py-4 flex items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <Button variant="ghost" size="sm" onClick={() => window.history.back()}><ArrowLeft className="h-4 w-4 mr-2" />Back</Button>
            <div className="flex items-center gap-3">
              <Key className="h-6 w-6 text-cyan-500" />
              <div>
                <h1 className="text-xl font-bold text-foreground">API Keys</h1>
                <p className="text-xs text-muted-foreground">Programmatic access with least-privilege scopes, IP allowlists, expiry & rotation</p>
              </div>
            </div>
          </div>
          <Button onClick={() => { resetForm(); setCreateOpen(true); }} className="bg-cyan-600 hover:bg-cyan-700 text-zinc-50" data-testid="button-create-api-key">
            <Plus className="h-4 w-4 mr-2" />Create API Key
          </Button>
        </div>
      </div>

      <PageContainer wide>
        {/* Stats */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {[
            { label: "Total keys", value: stats.total, icon: Key, tone: "text-cyan-500" },
            { label: "Active", value: stats.active, icon: ShieldCheck, tone: "text-green-500" },
            { label: "Expiring soon", value: stats.expiring, icon: Clock, tone: "text-amber-500" },
            { label: "Revoked / expired", value: stats.revoked, icon: Trash2, tone: "text-red-500" },
          ].map((s) => (
            <Card key={s.label}>
              <CardContent className="pt-5">
                <div className="flex items-center justify-between">
                  <p className="text-sm text-muted-foreground">{s.label}</p>
                  <s.icon className={`h-4 w-4 ${s.tone}`} />
                </div>
                <p className="text-2xl font-bold text-foreground mt-1">{s.value}</p>
              </CardContent>
            </Card>
          ))}
        </div>

        {/* Keys table */}
        <Card>
          <CardHeader>
            <CardTitle className="text-foreground flex items-center gap-2"><Key className="h-5 w-5 text-cyan-500" />Your API keys</CardTitle>
            <CardDescription>Admins see every key in the tenant. A key always acts as its owner — scopes only restrict it further.</CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            {isError ? (
              <div className="flex items-center justify-center py-12 text-red-500"><AlertTriangle className="h-6 w-6 mr-2" />Failed to load API keys.</div>
            ) : isLoading ? (
              <div className="flex items-center justify-center py-12"><RefreshCw className="h-6 w-6 animate-spin text-cyan-500" /></div>
            ) : (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow className="border-border hover:bg-transparent">
                      {["Name", "Prefix", "Scopes", "Restrictions", "Last used", "Usage", "Status", "Actions"].map((h) => (
                        <TableHead key={h} className="text-muted-foreground">{h}</TableHead>
                      ))}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {!keys || keys.length === 0 ? (
                      <TableRow><TableCell colSpan={8} className="text-center py-12 text-muted-foreground">
                        <Key className="h-8 w-8 mx-auto mb-2 opacity-50" />No API keys yet. Create one to get started.
                      </TableCell></TableRow>
                    ) : keys.map((k) => {
                      const st = keyStatus(k);
                      const live = !k.revokedAt && k.isActive;
                      return (
                        <TableRow key={k.id} className="border-border hover:bg-muted/50" data-testid={`api-key-row-${k.id}`}>
                          <TableCell className="text-foreground">
                            <div className="font-medium flex items-center gap-1.5">{k.name}{k.rotatedFromId && <RotateCw className="h-3 w-3 text-cyan-500" aria-label="rotated" />}</div>
                            {k.description && <div className="text-xs text-muted-foreground max-w-xs truncate">{k.description}</div>}
                          </TableCell>
                          <TableCell className="font-mono text-sm text-foreground/80">{k.keyPrefix}</TableCell>
                          <TableCell>
                            <div className="flex flex-wrap gap-1 max-w-[220px]">
                              {(k.scopes?.length ?? 0) === 0 ? <Badge variant="outline" className="text-xs text-amber-600 border-amber-400/40">full (owner)</Badge>
                                : k.scopes.slice(0, 3).map((s) => <Badge key={s} variant="outline" className="text-xs border-cyan-500/30 text-cyan-700 dark:text-cyan-400">{s}</Badge>)}
                              {(k.scopes?.length ?? 0) > 3 && <Badge variant="outline" className="text-xs">+{k.scopes.length - 3}</Badge>}
                            </div>
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">
                            <div className="flex items-center gap-1"><Network className="h-3 w-3" />{k.allowedIps?.length ? `${k.allowedIps.length} IP rule(s)` : "any IP"}</div>
                            {k.rateLimitPerMin ? <div className="flex items-center gap-1"><Activity className="h-3 w-3" />{k.rateLimitPerMin}/min</div> : null}
                            {k.expiresAt ? <div className="flex items-center gap-1"><Clock className="h-3 w-3" />exp {formatDate(k.expiresAt)}</div> : <div>no expiry</div>}
                          </TableCell>
                          <TableCell className="text-sm text-foreground/80">
                            {rel(k.lastUsedAt)}{k.lastUsedIp && <div className="text-xs text-muted-foreground font-mono">{k.lastUsedIp}</div>}
                          </TableCell>
                          <TableCell className="text-sm text-foreground/80">{formatNumber((k.usageCount ?? 0))}</TableCell>
                          <TableCell>
                            <Badge className={toneClass[st.tone]}>{st.label}</Badge>
                            {st.warn && <div className="text-[11px] text-amber-600 dark:text-amber-400 mt-0.5">{st.warn}</div>}
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-1">
                              <Button variant="ghost" size="sm" disabled={!live} onClick={() => openEdit(k)} title="Edit" data-testid={`button-edit-${k.id}`}><Pencil className="h-4 w-4" /></Button>
                              <Button variant="ghost" size="sm" disabled={!live} onClick={() => { setRotateKey(k); setGraceHours("0"); }} title="Rotate" data-testid={`button-rotate-${k.id}`}><RotateCw className="h-4 w-4" /></Button>
                              <Button variant="ghost" size="sm" disabled={!live} className="text-red-600 dark:text-red-400" onClick={() => { if (confirm(`Revoke "${k.name}"? This immediately disables the key.`)) revokeMutation.mutate(k.id); }} title="Revoke" data-testid={`button-revoke-${k.id}`}><Trash2 className="h-4 w-4" /></Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Best practices */}
        <Card>
          <CardHeader><CardTitle className="text-base flex items-center gap-2 text-foreground"><ShieldCheck className="h-5 w-5 text-green-500" />Security best practices</CardTitle></CardHeader>
          <CardContent className="grid md:grid-cols-2 gap-3 text-sm text-muted-foreground">
            {[
              "Grant the fewest scopes a key needs (least privilege). A key with no scopes inherits the owner's full access.",
              "Restrict each key to known source IPs/CIDRs so a leaked key can't be replayed from elsewhere.",
              "Set an expiry and rotate keys regularly — rotation supports a grace window for zero-downtime rollover.",
              "Keys are shown once at creation; only a SHA-256 hash is stored. Store the secret in a secrets manager, never in code.",
              "Send the key as the X-API-Key header (or Authorization: Bearer exsiem_…). Never put it in a URL.",
              "Revoke immediately if a key is exposed; create/rotate/revoke are all written to the security audit log.",
            ].map((t, i) => <div key={i} className="flex items-start gap-2"><Check className="h-4 w-4 text-green-500 mt-0.5 shrink-0" />{t}</div>)}
          </CardContent>
        </Card>
      </PageContainer>

      {/* Create / Edit dialog */}
      <Dialog open={createOpen || !!editKey} onOpenChange={(o) => { if (!o) { setCreateOpen(false); setEditKey(null); resetForm(); } }}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-foreground"><Key className="h-5 w-5 text-cyan-500" />{editKey ? "Edit API key" : "Create API key"}</DialogTitle>
            <DialogDescription>{editKey ? "Update this key's metadata, permissions, and restrictions. The secret is unchanged." : "Define a least-privilege key. The secret is shown once after creation."}</DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <Label>Name *</Label>
                <Input placeholder="e.g. Splunk forwarder (prod)" value={name} onChange={(e) => setName(e.target.value)} data-testid="input-key-name" />
              </div>
              <div className="space-y-1.5">
                <Label>Expiry date (optional)</Label>
                <Input type="date" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} data-testid="input-key-expiry" />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>Description (optional)</Label>
              <Textarea rows={2} placeholder="What is this key for? Who owns it?" value={description} onChange={(e) => setDescription(e.target.value)} />
            </div>
            <div className="space-y-1.5">
              <Label>Permissions (scopes)</Label>
              <ScopePicker scopes={scopes ?? []} selected={selectedScopes} onToggle={toggleScope} />
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <Label className="flex items-center gap-1.5"><Network className="h-3.5 w-3.5" />IP allowlist (optional)</Label>
                <Textarea rows={3} placeholder={"203.0.113.10\n10.0.0.0/24"} value={allowedIps} onChange={(e) => setAllowedIps(e.target.value)} className="font-mono text-sm" />
                <p className="text-xs text-muted-foreground">One IP or CIDR per line. Empty = any source.</p>
              </div>
              <div className="space-y-1.5">
                <Label className="flex items-center gap-1.5"><Activity className="h-3.5 w-3.5" />Rate limit (optional)</Label>
                <Input type="number" min={1} placeholder="requests / minute" value={rateLimit} onChange={(e) => setRateLimit(e.target.value)} />
                <p className="text-xs text-muted-foreground">Leave blank to use the tenant default.</p>
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => { setCreateOpen(false); setEditKey(null); resetForm(); }}>Cancel</Button>
            <Button className="bg-cyan-600 hover:bg-cyan-700 text-zinc-50" disabled={createMutation.isPending || updateMutation.isPending}
              onClick={editKey ? submitEdit : submitCreate} data-testid="button-submit-key">
              {(createMutation.isPending || updateMutation.isPending) ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" /> : <Check className="h-4 w-4 mr-2" />}
              {editKey ? "Save changes" : "Create key"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Rotate dialog */}
      <Dialog open={!!rotateKey} onOpenChange={(o) => { if (!o) setRotateKey(null); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-foreground"><RotateCw className="h-5 w-5 text-cyan-500" />Rotate "{rotateKey?.name}"</DialogTitle>
            <DialogDescription>Issues a new secret with the same permissions and restrictions. The old secret is retired.</DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label>Grace period for the old key (hours)</Label>
            <Input type="number" min={0} max={168} value={graceHours} onChange={(e) => setGraceHours(e.target.value)} />
            <p className="text-xs text-muted-foreground">0 = revoke the old key immediately. Up to 168h (7 days) keeps it valid so callers can roll over without downtime.</p>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRotateKey(null)}>Cancel</Button>
            <Button className="bg-cyan-600 hover:bg-cyan-700 text-zinc-50" disabled={rotateMutation.isPending}
              onClick={() => rotateKey && rotateMutation.mutate({ id: rotateKey.id, graceHours: Number(graceHours) || 0 })}>
              {rotateMutation.isPending ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" /> : <RotateCw className="h-4 w-4 mr-2" />}Rotate key
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* One-time reveal */}
      <Dialog open={!!revealKey} onOpenChange={(o) => { if (!o) setRevealKey(null); }}>
        <DialogContent className="max-w-xl">
          <DialogHeader><DialogTitle className="flex items-center gap-2 text-foreground"><ShieldCheck className="h-5 w-5 text-green-500" />Your new API key</DialogTitle></DialogHeader>
          <div className="space-y-4">
            <div className="flex items-start gap-2 p-3 rounded-lg bg-amber-50 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-500/30">
              <AlertTriangle className="h-5 w-5 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
              <p className="text-sm text-amber-800 dark:text-amber-300">Copy this secret now — it is shown <strong>only once</strong> and cannot be retrieved again. If you lose it, rotate the key.</p>
            </div>
            <div className="flex items-center gap-2">
              <Input readOnly value={revealKey ?? ""} className="font-mono text-sm" data-testid="reveal-key-value" />
              <Button variant="outline" size="sm" onClick={() => revealKey && copyKey(revealKey)} className="shrink-0">{copied ? <Check className="h-4 w-4 text-green-500" /> : <Copy className="h-4 w-4" />}</Button>
            </div>
            <div className="space-y-1.5">
              <Label className="text-xs text-muted-foreground">Use it like this:</Label>
              <ExternalAddressNotice address={address} />
              <pre className="text-xs bg-muted rounded-md p-3 overflow-x-auto text-foreground">{`curl -H "X-API-Key: ${revealKey ?? "<key>"}" \\\n  ${origin}/api/siem/logs`}</pre>
            </div>
          </div>
          <DialogFooter><Button onClick={() => setRevealKey(null)} className="bg-cyan-600 hover:bg-cyan-700 text-zinc-50">Done — I've saved it</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
    </RoleGuard>
  );
}
