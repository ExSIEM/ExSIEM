/**
 * Log Search's "Add to notebook": the query that just ran goes to the end of an
 * investigation notebook (server/notebooks.ts appendCell, one atomic UPDATE), or
 * starts a new one. With "keep the result" on, the notebook runs it at once so
 * its snapshot records what was seen now. Hidden for a role that cannot read
 * notebooks (the list answers 403).
 */
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useLocation } from "wouter";
import { BookOpen } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToastAction } from "@/components/ui/toast";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";

interface NotebookSummary { id: string; title: string }
const NEW = "__new__";

export function AddToNotebookDialog({ query }: { query: string }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [, navigate] = useLocation();
  const [open, setOpen] = useState(false);
  const [target, setTarget] = useState<string>("");
  const [title, setTitle] = useState("");
  const [keep, setKeep] = useState(true);
  const { data, isError } = useQuery<NotebookSummary[]>({ queryKey: ["/api/notebooks"], retry: false });

  const add = useMutation({
    mutationFn: async () => {
      let id = target;
      let cellId: string;
      if (!target || target === NEW) {
        const n = await apiJson<{ id: string; cells: { id: string }[] }>("/api/notebooks", "POST", {
          title: (title.trim() || "Investigation").slice(0, 200),
          cells: [{ id: `q${Date.now().toString(36)}`, type: "query", source: query }],
        });
        id = n.id;
        cellId = n.cells[0].id;
      } else {
        cellId = (await apiJson<{ id: string }>(`/api/notebooks/${encodeURIComponent(id)}/cells`, "POST", { type: "query", source: query })).id;
      }
      // The run is best-effort: the cell is already saved, and a refusal is itself recorded on it.
      let ran = false;
      if (keep) {
        try { await apiJson(`/api/notebooks/${encodeURIComponent(id)}/cells/${encodeURIComponent(cellId)}/run`, "POST"); ran = true; } catch { ran = false; }
      }
      return { id, ran };
    },
    onSuccess: ({ id, ran }) => {
      void qc.invalidateQueries({ queryKey: ["/api/notebooks"] });
      setOpen(false);
      toast({
        title: "Added to notebook",
        description: keep && !ran ? "The query is in the notebook; running it there did not finish — run it from the notebook." : keep ? "With what it returned now." : undefined,
        action: <ToastAction altText="Open notebook" onClick={() => navigate(`/notebooks?open=${encodeURIComponent(id)}`)}>Open</ToastAction>,
      });
    },
    onError: (e: Error) => toast({ title: "Not added", description: e.message, variant: "destructive" }),
  });

  if (isError) return null;
  const creating = !target || target === NEW;
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="outline" size="sm" data-testid="button-add-to-notebook" title="Add the exact query that ran to an investigation notebook">
          <BookOpen className="h-4 w-4 mr-2" />
          Add to notebook
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader><DialogTitle>Add to notebook</DialogTitle></DialogHeader>
        <div className="space-y-3">
          <code className="block text-xs font-mono bg-muted rounded p-2 break-all" data-testid="text-notebook-query">{query}</code>
          <Select value={target || NEW} onValueChange={setTarget}>
            <SelectTrigger data-testid="select-notebook"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value={NEW}>New notebook…</SelectItem>
              {data?.map((n) => <SelectItem key={n.id} value={n.id}>{n.title}</SelectItem>)}
            </SelectContent>
          </Select>
          {creating && <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Notebook title" data-testid="input-new-notebook-title" />}
          <div className="flex items-center gap-2">
            <Checkbox id="nb-keep" checked={keep} onCheckedChange={(v) => setKeep(v === true)} data-testid="checkbox-notebook-keep-result" />
            <Label htmlFor="nb-keep" className="text-sm font-normal">Run it there now and keep what it returns</Label>
          </div>
          <Button onClick={() => add.mutate()} disabled={add.isPending || !query.trim()} data-testid="button-confirm-add-to-notebook">Add</Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
