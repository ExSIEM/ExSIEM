import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { Card, CardContent } from "@/components/ui/card";
import { PageContainer } from "@/components/layout/PageContainer";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { FileText, RefreshCw, Trash2, Settings, CheckCircle2, XCircle, Clock, Activity, Search, AlertTriangle, Files } from "lucide-react";
import { formatNumber, formatTime } from "@/lib/clock";

/**
 * Server-side file tail sources (`/api/file-watch-sources`).
 *
 * The tailer existed as an API-only feature: the row was the operator's whole
 * surface. This page shows what that row now says — files tracked, lines
 * stored, lines the ingest gate DISCARDED, last read, last error — because
 * "enabled, 0 events, no error" used to be indistinguishable from an empty
 * file, a glob that matched nothing, or a gate that ate everything.
 *
 * "Check pattern" dry-runs the config through POST /validate before saving:
 * a glob that resolves to no readable files is the single most common
 * "the SIEM isn't collecting" case, and the product answers it up front.
 */
interface FileWatchSource {
  id: string;
  name: string;
  pathGlob: string;
  sourceLabel: string | null;
  multilinePattern: string | null;
  enabled: boolean;
  encoding: string;
  startAt: "end" | "beginning";
  excludeGlob: string | null;
  pollIntervalMs: number;
  lastError: string | null;
  lastReadAt: string | null;
  eventsRead: number;
  eventsDropped: number;
  filesTracked: number;
}
interface ValidateResult { ok: boolean; errors: string[]; warnings: string[]; matchedFiles: string[]; truncated: boolean }

const EMPTY_FORM = { name: "", pathGlob: "", sourceLabel: "", startAt: "end", pollIntervalMs: "2000", encoding: "utf8", excludeGlob: "", multilinePattern: "" };
type Form = typeof EMPTY_FORM;

export default function FileWatchSources() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<Form>(EMPTY_FORM);
  const [check, setCheck] = useState<ValidateResult | null>(null);
  const [checking, setChecking] = useState(false);

  const { data: sources = [], isLoading, isError } = useQuery<FileWatchSource[]>({
    queryKey: ["/api/file-watch-sources"],
    queryFn: () => apiJson("/api/file-watch-sources"),
    refetchInterval: 30_000,
  });

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ["/api/file-watch-sources"] });
  const onError = (title: string) => (e: any) => toast({ title, description: e?.message, variant: "destructive" });

  const createMut = useMutation({
    mutationFn: (body: Record<string, unknown>) => apiJson<FileWatchSource>("/api/file-watch-sources", "POST", body),
    onSuccess: () => { invalidate(); setDialogOpen(false); toast({ title: "Watch source added" }); },
    onError: onError("Could not add source"),
  });
  const updateMut = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) => apiJson<FileWatchSource>(`/api/file-watch-sources/${id}`, "PATCH", body),
    onSuccess: () => { invalidate(); setDialogOpen(false); toast({ title: "Watch source updated" }); },
    onError: onError("Could not update source"),
  });
  const deleteMut = useMutation({
    mutationFn: (id: string) => apiJson(`/api/file-watch-sources/${id}`, "DELETE"),
    onSuccess: () => { invalidate(); toast({ title: "Watch source removed" }); },
    onError: onError("Could not remove source"),
  });
  const toggleMut = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => apiJson(`/api/file-watch-sources/${id}`, "PATCH", { enabled }),
    onSuccess: () => invalidate(),
    onError: onError("Could not toggle source"),
  });

  function openCreate() { setEditingId(null); setForm(EMPTY_FORM); setCheck(null); setDialogOpen(true); }
  function openEdit(s: FileWatchSource) {
    setEditingId(s.id); setCheck(null);
    setForm({ name: s.name, pathGlob: s.pathGlob, sourceLabel: s.sourceLabel ?? "", startAt: s.startAt, pollIntervalMs: String(s.pollIntervalMs), encoding: s.encoding, excludeGlob: s.excludeGlob ?? "", multilinePattern: s.multilinePattern ?? "" });
    setDialogOpen(true);
  }
  function bodyFromForm(): Record<string, unknown> {
    return {
      name: form.name.trim(), pathGlob: form.pathGlob.trim(), sourceLabel: form.sourceLabel.trim() || null,
      startAt: form.startAt, pollIntervalMs: Number(form.pollIntervalMs) || 2000, encoding: form.encoding,
      excludeGlob: form.excludeGlob.trim() || null, multilinePattern: form.multilinePattern.trim() || null,
    };
  }
  async function handleCheck() {
    setChecking(true);
    try { setCheck(await apiJson<ValidateResult>("/api/file-watch-sources/validate", "POST", bodyFromForm())); }
    catch (e: any) { setCheck({ ok: false, errors: [e?.message ?? "Check failed"], warnings: [], matchedFiles: [], truncated: false }); }
    finally { setChecking(false); }
  }
  function handleSave() {
    const body = bodyFromForm();
    if (!body.name || !body.pathGlob) { toast({ title: "Name and path pattern are required", variant: "destructive" }); return; }
    if (editingId) updateMut.mutate({ id: editingId, body }); else createMut.mutate({ ...body, enabled: true });
  }

  const totalRead = sources.reduce((n, s) => n + (s.eventsRead ?? 0), 0);
  const totalDropped = sources.reduce((n, s) => n + (s.eventsDropped ?? 0), 0);

  return (
    <RoleGuard minimum="admin" fallback="page">
    <PageContainer wide>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <FileText className="h-6 w-6 text-cyan-400" /> File Watch Sources
          </h1>
          <p className="text-sm text-muted-foreground mt-1">Tail log files on this SIEM host — nginx access logs, an application's rotating JSON log, a drop directory. Rotation and truncation are handled; the ingest gate's security-score filter is skipped for these hand-picked files.</p>
        </div>
        <Button onClick={openCreate} className="bg-cyan-700 hover:bg-cyan-600 text-zinc-50" data-testid="button-add-file-watch">
          <FileText className="h-4 w-4 mr-2" /> Add Watch Source
        </Button>
      </div>

      {sources.length > 0 && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          <Card><CardContent className="p-4"><p className="text-xs text-muted-foreground">Sources</p><p className="text-xl font-semibold">{sources.length}</p></CardContent></Card>
          <Card><CardContent className="p-4"><p className="text-xs text-muted-foreground">Files tracked</p><p className="text-xl font-semibold">{sources.reduce((n, s) => n + (s.filesTracked ?? 0), 0)}</p></CardContent></Card>
          <Card><CardContent className="p-4"><p className="text-xs text-muted-foreground">Lines stored</p><p className="text-xl font-semibold">{formatNumber(totalRead)}</p></CardContent></Card>
          <Card><CardContent className="p-4"><p className="text-xs text-muted-foreground">Discarded by gate</p><p className={`text-xl font-semibold ${totalDropped > 0 ? "text-yellow-400" : ""}`}>{formatNumber(totalDropped)}</p></CardContent></Card>
        </div>
      )}

      {isError && <div className="flex items-center justify-center py-12 text-red-400"><XCircle className="h-6 w-6 mr-2" />Failed to load file watch sources.</div>}
      {isLoading && <div className="text-center py-12 text-muted-foreground">Loading…</div>}
      {!isLoading && !isError && sources.length === 0 && (
        <Card><CardContent className="py-12 text-center">
          <FileText className="h-12 w-12 mx-auto mb-4 text-muted-foreground" />
          <p className="text-foreground/80 font-medium mb-1">No files are being tailed</p>
          <p className="text-sm text-muted-foreground mb-4">Add a source with an absolute path or glob under the host's allowed roots (FILE_WATCH_ALLOWED_ROOTS, default /var/log).</p>
        </CardContent></Card>
      )}

      {sources.length > 0 && (
        <div className="space-y-3">
          {sources.map((s) => (
            <Card key={s.id} data-testid={`file-watch-${s.id}`}>
              <CardContent className="p-4 flex items-center gap-3 flex-wrap">
                <FileText className={`h-4 w-4 shrink-0 ${s.enabled ? "text-cyan-400" : "text-muted-foreground"}`} />
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-medium text-foreground truncate">{s.name}</p>
                  <p className="text-xs text-muted-foreground font-mono truncate">{s.pathGlob}{s.excludeGlob ? `  (excluding ${s.excludeGlob})` : ""}</p>
                  <p className="text-xs text-muted-foreground">every {s.pollIntervalMs} ms · from {s.startAt === "beginning" ? "the beginning" : "the end"} · {s.encoding}{s.multilinePattern ? " · multiline" : ""}</p>
                  {s.lastError && <p className="text-xs text-red-400 truncate mt-0.5">⚠ {s.lastError}</p>}
                  {!s.lastError && s.enabled && s.eventsRead === 0 && s.eventsDropped > 0 && (
                    <p className="text-xs text-yellow-400 mt-0.5"><AlertTriangle className="inline h-3 w-3 mr-1" />Every line read so far was discarded by a noise pattern, a gate rule, or dedup — nothing has been stored.</p>
                  )}
                  {!s.lastError && s.enabled && s.filesTracked === 0 && (
                    <p className="text-xs text-yellow-400 mt-0.5"><AlertTriangle className="inline h-3 w-3 mr-1" />The pattern currently matches no readable files.</p>
                  )}
                </div>
                <div className="flex items-center gap-2 flex-wrap">
                  <Badge className="bg-muted text-foreground/80 border-border text-xs" title="Files tracked"><Files className="h-3 w-3 mr-1" />{s.filesTracked ?? 0}</Badge>
                  <Badge className="bg-muted text-foreground/80 border-border text-xs" title="Lines stored"><Activity className="h-3 w-3 mr-1" />{formatNumber((s.eventsRead ?? 0))}</Badge>
                  {s.eventsDropped > 0 && <Badge className="bg-yellow-900/40 text-yellow-400 border-yellow-800 text-xs" title="Lines discarded by the ingest gate">{formatNumber(s.eventsDropped)} dropped</Badge>}
                  {s.lastReadAt && !isNaN(new Date(s.lastReadAt).getTime()) && <Badge className="bg-muted text-muted-foreground border-border text-xs"><Clock className="h-3 w-3 mr-1" />{formatTime(s.lastReadAt)}</Badge>}
                </div>
                <Switch checked={s.enabled} onCheckedChange={(v) => toggleMut.mutate({ id: s.id, enabled: v })} aria-label={`${s.enabled ? "Disable" : "Enable"} ${s.name}`} />
                <div className="flex gap-1">
                  <Button size="icon" variant="ghost" className="h-7 w-7 text-muted-foreground hover:text-foreground" title="Edit" onClick={() => openEdit(s)}><Settings className="h-3.5 w-3.5" /></Button>
                  <Button size="icon" variant="ghost" className="h-7 w-7 text-muted-foreground hover:text-red-400" title="Delete" onClick={() => { if (confirm(`Stop tailing "${s.name}"?`)) deleteMut.mutate(s.id); }}><Trash2 className="h-3.5 w-3.5" /></Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader><DialogTitle className="flex items-center gap-2"><FileText className="h-4 w-4 text-cyan-400" />{editingId ? "Edit Watch Source" : "Add Watch Source"}</DialogTitle></DialogHeader>
          <div className="space-y-3 py-2">
            <div className="space-y-1"><Label className="text-xs">Name</Label><Input value={form.name} onChange={(e) => setForm((p) => ({ ...p, name: e.target.value }))} placeholder="e.g. nginx access log" /></div>
            <div className="space-y-1"><Label className="text-xs">Path or glob (absolute)</Label><Input className="font-mono" value={form.pathGlob} onChange={(e) => setForm((p) => ({ ...p, pathGlob: e.target.value }))} placeholder="/var/log/nginx/access.log or /var/log/app/**/*.log" /></div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1"><Label className="text-xs">Source label (optional)</Label><Input value={form.sourceLabel} onChange={(e) => setForm((p) => ({ ...p, sourceLabel: e.target.value }))} placeholder="defaults to the file name" /></div>
              <div className="space-y-1"><Label className="text-xs">Exclude glob (optional)</Label><Input className="font-mono" value={form.excludeGlob} onChange={(e) => setForm((p) => ({ ...p, excludeGlob: e.target.value }))} placeholder="/var/log/app/**/*.gz" /></div>
            </div>
            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1"><Label className="text-xs">Start at</Label>
                <Select value={form.startAt} onValueChange={(v) => setForm((p) => ({ ...p, startAt: v }))}><SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent><SelectItem value="end">End (new lines only)</SelectItem><SelectItem value="beginning">Beginning (backfill)</SelectItem></SelectContent></Select></div>
              <div className="space-y-1"><Label className="text-xs">Poll interval (ms)</Label><Input type="number" min={250} max={300000} value={form.pollIntervalMs} onChange={(e) => setForm((p) => ({ ...p, pollIntervalMs: e.target.value }))} /></div>
              <div className="space-y-1"><Label className="text-xs">Encoding</Label>
                <Select value={form.encoding} onValueChange={(v) => setForm((p) => ({ ...p, encoding: v }))}><SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent><SelectItem value="utf8">UTF-8</SelectItem><SelectItem value="latin1">Latin-1</SelectItem><SelectItem value="ascii">ASCII</SelectItem></SelectContent></Select></div>
            </div>
            <div className="space-y-1"><Label className="text-xs">Multiline start pattern (optional regex)</Label><Input className="font-mono" value={form.multilinePattern} onChange={(e) => setForm((p) => ({ ...p, multilinePattern: e.target.value }))} placeholder="^\d{4}-\d{2}-\d{2}  (lines that don't match are joined to the previous event)" /></div>
            {editingId && form.startAt === "beginning" && <p className="text-xs text-muted-foreground">Changing "Start at" forgets this source's saved offsets, so switching to Beginning re-reads the matched files from the top.</p>}

            <div className="rounded border border-border p-3 space-y-2">
              <div className="flex items-center justify-between">
                <p className="text-xs font-medium text-foreground/80">Check the pattern before saving</p>
                <Button size="sm" variant="outline" onClick={handleCheck} disabled={checking || !form.pathGlob.trim()} data-testid="button-check-pattern">
                  {checking ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5 mr-1" />}{checking ? "" : "Check pattern"}
                </Button>
              </div>
              {check && (
                <div className="text-xs space-y-1">
                  {check.errors.map((e, i) => <p key={`e${i}`} className="text-red-400"><XCircle className="inline h-3 w-3 mr-1" />{e}</p>)}
                  {check.warnings.map((w, i) => <p key={`w${i}`} className="text-yellow-400"><AlertTriangle className="inline h-3 w-3 mr-1" />{w}</p>)}
                  {check.ok && check.matchedFiles.length > 0 && (
                    <div><p className="text-green-400"><CheckCircle2 className="inline h-3 w-3 mr-1" />{check.matchedFiles.length}{check.truncated ? "+" : ""} readable file(s) match right now:</p>
                      <ul className="font-mono text-muted-foreground pl-4 max-h-28 overflow-auto">{check.matchedFiles.slice(0, 12).map((f) => <li key={f}>{f}</li>)}{check.matchedFiles.length > 12 && <li>…</li>}</ul></div>
                  )}
                  {check.ok && check.matchedFiles.length === 0 && check.warnings.length === 0 && <p className="text-yellow-400">No files match yet — the source will start collecting if they appear.</p>}
                </div>
              )}
            </div>
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setDialogOpen(false)} className="text-muted-foreground">Cancel</Button>
            <Button onClick={handleSave} disabled={createMut.isPending || updateMut.isPending} className="bg-cyan-700 hover:bg-cyan-600 text-zinc-50" data-testid="button-save-file-watch">
              {(createMut.isPending || updateMut.isPending) ? <RefreshCw className="h-4 w-4 animate-spin" /> : editingId ? "Save" : "Add Source"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </PageContainer>
    </RoleGuard>
  );
}
