/**
 * Investigation notebooks — notes and ExQL query cells in order, each query
 * keeping a snapshot of what it returned when it ran (server/notebooks.ts).
 * A tab of Threat Hunting (pages/hunting-hub.tsx).
 */
import { useEffect, useState } from "react";
import { Link, useSearch } from "wouter";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/hooks/use-toast";
import { apiDownload, apiJson } from "@/lib/queryClient";
import { formatDateTime, formatNumber } from "@/lib/clock";
import { BookOpen, Download, FileText, Loader2, Play, Plus, Save, Terminal, Trash2, ArrowUp, ArrowDown } from "lucide-react";

interface Snapshot { ranAt: string; query: string; total: number | null; columns: string[]; rows: Record<string, unknown>[]; truncated: boolean; error: string | null }
interface Cell { id: string; type: "markdown" | "query"; source: string; timeRange?: string | null; result?: Snapshot | null }
interface NotebookSummary { id: string; title: string; caseId: string | null; cellCount: number; updatedAt: string }
interface Notebook { id: string; title: string; caseId: string | null; cells: Cell[]; updatedAt: string }

const newId = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
const TIME_RANGES = ["1h", "24h", "7d", "30d"];

function SnapshotView({ r }: { r: Snapshot }) {
  if (r.error) return <p className="text-sm text-destructive" data-testid="text-cell-error">Refused at {formatDateTime(r.ranAt)}: {r.error}</p>;
  return (
    <div className="space-y-2">
      <p className="text-xs text-muted-foreground" data-testid="text-cell-ran">
        Ran {formatDateTime(r.ranAt)} — {formatNumber(r.total ?? r.rows.length)} result(s){r.truncated ? `, first ${r.rows.length} kept` : ""}
      </p>
      {r.rows.length > 0 && (
        <div className="overflow-x-auto rounded border max-h-80">
          <table className="w-full text-xs">
            <thead className="bg-muted/50 sticky top-0"><tr>{r.columns.map((c) => <th key={c} className="px-2 py-1 text-left font-medium">{c}</th>)}</tr></thead>
            <tbody>
              {r.rows.map((row, i) => (
                <tr key={i} className="border-t">{r.columns.map((c) => <td key={c} className="px-2 py-1 font-mono align-top break-all">{typeof row[c] === "object" ? JSON.stringify(row[c]) : String(row[c] ?? "")}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function Editor({ id, onDeleted }: { id: string; onDeleted: () => void }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const { data, isLoading } = useQuery<Notebook>({ queryKey: ["/api/notebooks", id] });
  const [title, setTitle] = useState("");
  const [caseId, setCaseId] = useState("");
  const [cells, setCells] = useState<Cell[]>([]);
  const [dirty, setDirty] = useState(false);
  const [running, setRunning] = useState<string | null>(null);

  useEffect(() => {
    if (data) { setTitle(data.title); setCaseId(data.caseId ?? ""); setCells(data.cells ?? []); setDirty(false); }
  }, [data]);

  const edit = (next: Cell[]) => { setCells(next); setDirty(true); };
  const save = async (): Promise<Notebook> => {
    // baseUpdatedAt: the server refuses (409) if the notebook changed since this editor loaded it.
    const body = { title: title.trim() || "Untitled notebook", caseId: caseId.trim() || null, cells: cells.map(({ result, ...c }) => c), baseUpdatedAt: data?.updatedAt };
    const n = await apiJson<Notebook>(`/api/notebooks/${id}`, "PUT", body);
    qc.setQueryData(["/api/notebooks", id], n);
    void qc.invalidateQueries({ queryKey: ["/api/notebooks"], exact: true });
    setDirty(false);
    return n;
  };
  const saveM = useMutation({ mutationFn: save, onSuccess: () => toast({ title: "Notebook saved" }), onError: (e: Error) => toast({ title: "Not saved", description: e.message, variant: "destructive" }) });
  const del = useMutation({
    mutationFn: () => apiJson(`/api/notebooks/${id}`, "DELETE"),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["/api/notebooks"], exact: true }); onDeleted(); },
    onError: (e: Error) => toast({ title: "Not deleted", description: e.message, variant: "destructive" }),
  });

  const run = async (cellId: string) => {
    setRunning(cellId);
    try {
      if (dirty) await save(); // a run uses the saved query, so save first
      const cell = await apiJson<Cell>(`/api/notebooks/${id}/cells/${cellId}/run`, "POST");
      setCells((cs) => cs.map((c) => (c.id === cellId ? cell : c)));
      void qc.invalidateQueries({ queryKey: ["/api/notebooks", id] });
    } catch (e: any) {
      toast({ title: "Query did not run", description: e?.message, variant: "destructive" });
    } finally { setRunning(null); }
  };

  const move = (i: number, d: -1 | 1) => { const j = i + d; if (j < 0 || j >= cells.length) return; const n = cells.slice(); [n[i], n[j]] = [n[j], n[i]]; edit(n); };

  if (isLoading || !data) return <div className="p-6"><Loader2 className="h-5 w-5 animate-spin" /></div>;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Input value={title} onChange={(e) => { setTitle(e.target.value); setDirty(true); }} className="max-w-md font-semibold" aria-label="Notebook title" data-testid="input-notebook-title" />
        <Input value={caseId} onChange={(e) => { setCaseId(e.target.value); setDirty(true); }} placeholder="Case ID (optional)" className="max-w-xs" aria-label="Linked case" data-testid="input-notebook-case" />
        {data.caseId && <Link href={`/cases/${encodeURIComponent(data.caseId)}`} className="text-sm underline" data-testid="link-notebook-case">Open case</Link>}
        <Button size="sm" onClick={() => saveM.mutate()} disabled={!dirty || saveM.isPending} data-testid="button-save-notebook"><Save className="h-4 w-4 mr-1" />Save</Button>
        <Button size="sm" variant="outline" onClick={() => { apiDownload(`/api/notebooks/${id}/export.md`, "notebook.md").catch((e: Error) => toast({ title: "Export failed", description: e.message, variant: "destructive" })); }} data-testid="button-export-notebook"><Download className="h-4 w-4 mr-1" />Export Markdown</Button>
        <Button size="sm" variant="ghost" className="text-destructive" onClick={() => { if (confirm("Delete this notebook?")) del.mutate(); }} data-testid="button-delete-notebook"><Trash2 className="h-4 w-4" /></Button>
      </div>

      {cells.map((c, i) => (
        <Card key={c.id} data-testid={`cell-${c.type}`}>
          <CardContent className="pt-4 space-y-2">
            <div className="flex items-center gap-2">
              <Badge variant="outline">{c.type === "query" ? "ExQL" : "Note"}</Badge>
              {c.type === "query" && (
                <select className="h-8 rounded border bg-background px-2 text-xs" value={c.timeRange ?? "24h"} aria-label="Time range"
                  onChange={(e) => edit(cells.map((x) => (x.id === c.id ? { ...x, timeRange: e.target.value, result: null } : x)))}>
                  {TIME_RANGES.map((t) => <option key={t} value={t}>{t}</option>)}
                </select>
              )}
              <div className="ml-auto flex gap-1">
                <Button size="icon" variant="ghost" onClick={() => move(i, -1)} aria-label="Move up"><ArrowUp className="h-4 w-4" /></Button>
                <Button size="icon" variant="ghost" onClick={() => move(i, 1)} aria-label="Move down"><ArrowDown className="h-4 w-4" /></Button>
                <Button size="icon" variant="ghost" onClick={() => edit(cells.filter((x) => x.id !== c.id))} aria-label="Remove cell"><Trash2 className="h-4 w-4" /></Button>
              </div>
            </div>
            <Textarea value={c.source} rows={c.type === "query" ? 3 : 4}
              className={c.type === "query" ? "font-mono text-sm" : "text-sm"}
              placeholder={c.type === "query" ? "source=* | where severity=\"high\" | stats count by host" : "What you are looking for, and what the results mean"}
              onChange={(e) => edit(cells.map((x) => (x.id === c.id ? { ...x, source: e.target.value, result: x.type === "query" ? null : x.result } : x)))} />
            {c.type === "query" && (
              <div className="space-y-2">
                <Button size="sm" onClick={() => { void run(c.id); }} disabled={running !== null || !c.source.trim()} data-testid="button-run-cell">
                  {running === c.id ? <Loader2 className="h-4 w-4 mr-1 animate-spin" /> : <Play className="h-4 w-4 mr-1" />}Run
                </Button>
                {c.result ? <SnapshotView r={c.result} /> : <p className="text-xs text-muted-foreground">Not run since the query last changed.</p>}
              </div>
            )}
          </CardContent>
        </Card>
      ))}
      <div className="flex gap-2">
        <Button size="sm" variant="outline" onClick={() => edit([...cells, { id: newId(), type: "markdown", source: "" }])} data-testid="button-add-note"><FileText className="h-4 w-4 mr-1" />Add note</Button>
        <Button size="sm" variant="outline" onClick={() => edit([...cells, { id: newId(), type: "query", source: "", timeRange: "24h" }])} data-testid="button-add-query"><Terminal className="h-4 w-4 mr-1" />Add query</Button>
      </div>
    </div>
  );
}

export default function NotebooksPage({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const { data: list = [], isLoading } = useQuery<NotebookSummary[]>({ queryKey: ["/api/notebooks"] });
  // ?open=<id> — the case page's notebook links land on the notebook itself.
  const search = useSearch();
  const [selected, setSelected] = useState<string | null>(() => new URLSearchParams(search).get("open"));
  useEffect(() => { const id = new URLSearchParams(search).get("open"); if (id) setSelected(id); }, [search]);
  const create = useMutation({
    mutationFn: () => apiJson<Notebook>("/api/notebooks", "POST", { title: "Untitled investigation", cells: [{ id: newId(), type: "markdown", source: "" }] }),
    onSuccess: (n) => { void qc.invalidateQueries({ queryKey: ["/api/notebooks"], exact: true }); setSelected(n.id); },
    onError: (e: Error) => toast({ title: "Could not create a notebook", description: e.message, variant: "destructive" }),
  });

  return (
    <div className={embedded ? "space-y-4" : "p-6 space-y-4"}>
      {!embedded && <h1 className="text-2xl font-semibold flex items-center gap-2"><BookOpen className="h-6 w-6" />Notebooks</h1>}
      <div className="grid gap-4 lg:grid-cols-[18rem_1fr]">
        <Card>
          <CardHeader className="pb-2 flex flex-row items-center justify-between">
            <CardTitle className="text-sm">Investigations</CardTitle>
            <Button size="sm" onClick={() => create.mutate()} disabled={create.isPending} data-testid="button-new-notebook"><Plus className="h-4 w-4 mr-1" />New</Button>
          </CardHeader>
          <CardContent className="space-y-1">
            {isLoading && <Loader2 className="h-4 w-4 animate-spin" />}
            {!isLoading && list.length === 0 && <p className="text-sm text-muted-foreground">No notebooks yet. A notebook keeps your notes and queries in order, with what each query returned when you ran it.</p>}
            {list.map((n) => (
              <button key={n.id} onClick={() => setSelected(n.id)} data-testid={`notebook-${n.id}`}
                className={`w-full text-left rounded px-2 py-1.5 text-sm hover:bg-muted ${selected === n.id ? "bg-muted" : ""}`}>
                <div className="font-medium truncate">{n.title}</div>
                <div className="text-xs text-muted-foreground">{n.cellCount} cell(s){n.caseId ? ` · case ${n.caseId.slice(0, 8)}` : ""} · {formatDateTime(n.updatedAt)}</div>
              </button>
            ))}
          </CardContent>
        </Card>
        <div>{selected ? <Editor key={selected} id={selected} onDeleted={() => setSelected(null)} /> : <p className="text-sm text-muted-foreground p-4">Pick a notebook, or start a new one.</p>}</div>
      </div>
    </div>
  );
}
