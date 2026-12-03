/**
 * The case's investigation notebooks (server/notebooks.ts), on the case page:
 * the ones linked to this case, and a button that starts a new one already
 * linked. Hidden for a role that cannot read notebooks (the list answers 403).
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useLocation } from "wouter";
import { BookOpen, Plus } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { formatDateTime } from "@/lib/clock";

interface NotebookSummary { id: string; title: string; cellCount: number; updatedAt: string }

export function CaseNotebooksCard({ caseId, caseTitle }: { caseId: string; caseTitle: string }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [, navigate] = useLocation();
  const key = ["/api/notebooks", "case", caseId];
  const { data, isError } = useQuery<NotebookSummary[]>({
    queryKey: key,
    queryFn: () => apiJson<NotebookSummary[]>(`/api/notebooks?caseId=${encodeURIComponent(caseId)}`),
    retry: false,
  });
  const create = useMutation({
    mutationFn: () => apiJson<{ id: string }>("/api/notebooks", "POST", {
      title: `Case: ${caseTitle}`.slice(0, 200),
      caseId,
      cells: [{ id: `n${Date.now().toString(36)}`, type: "markdown", source: "" }],
    }),
    onSuccess: (n) => {
      void qc.invalidateQueries({ queryKey: key });
      navigate(`/notebooks?open=${encodeURIComponent(n.id)}`);
    },
    onError: (e: Error) => toast({ title: "Could not start a notebook", description: e.message, variant: "destructive" }),
  });

  if (isError) return null; // not readable by this role
  return (
    <Card data-testid="panel-case-notebooks">
      <CardHeader className="pb-2 flex flex-row items-center justify-between">
        <CardTitle className="text-base flex items-center gap-2"><BookOpen className="h-4 w-4" />Notebooks</CardTitle>
        <Button size="sm" variant="outline" onClick={() => create.mutate()} disabled={create.isPending} data-testid="button-case-new-notebook">
          <Plus className="h-4 w-4 mr-1" />New
        </Button>
      </CardHeader>
      <CardContent className="space-y-1 text-sm">
        {!data?.length && <p className="text-muted-foreground">No notebook for this case yet. One keeps the queries you run and what each returned, in order.</p>}
        {data?.map((n) => (
          <Link key={n.id} href={`/notebooks?open=${encodeURIComponent(n.id)}`} className="block rounded px-2 py-1 hover:bg-muted" data-testid={`link-case-notebook-${n.id}`}>
            <div className="font-medium truncate">{n.title}</div>
            <div className="text-xs text-muted-foreground">{n.cellCount} cell(s) · {formatDateTime(n.updatedAt)}</div>
          </Link>
        ))}
      </CardContent>
    </Card>
  );
}
