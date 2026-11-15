/**
 * What containment is in force right now, each with a way to undo it.
 *
 * Until this card there was no list: an isolation or a block was a line in a
 * run's log, and lifting it meant finding the host or the firewall. A block
 * with no authored duration was permanent and nothing said so.
 *
 * Undo reverses the action through whatever applied it and reports what
 * happened — if the reverse does not take effect the entry STAYS here, with the
 * reason, because it is still in force. A disabled account has no reverse
 * ExSIEM can perform; it can only be marked as re-enabled elsewhere.
 */
import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { formatDateTime } from "@/lib/clock";
import { timeAgo } from "@/lib/safeDate";
import { Loader2 } from "lucide-react";

export interface ContainmentItem {
  id: string; verb: "block_ip" | "isolate_host" | "disable_user"; target: string; via: string | null; reason: string | null;
  requestedBy: string | null; requestedByName: string | null; createdAt: string; expiresAt: string | null;
  liftedAt: string | null; liftedBy: string | null; liftedByName: string | null; liftDetail: string | null; canUndo: boolean;
}

const IN_FORCE: Record<ContainmentItem["verb"], string> = { isolate_host: "Isolated", block_ip: "Blocked", disable_user: "Disabled" };
const UNDO_LABEL: Record<ContainmentItem["verb"], string> = { isolate_host: "Lift isolation", block_ip: "Unblock", disable_user: "Mark re-enabled" };
const UNDO_ASK: Record<ContainmentItem["verb"], (t: string) => string> = {
  isolate_host: (t) => `Lift the isolation of ${t}? It goes back on the network.`,
  block_ip: (t) => `Unblock ${t}? Traffic from it is allowed again.`,
  disable_user: (t) => `Mark ${t} as re-enabled? ExSIEM cannot re-enable an account — this only records that someone did it where the account lives.`,
};
/** `agent` → "an ExSIEM agent"; a connector method is shown as it is named. */
const viaText = (via: string | null) => (!via ? "" : via === "agent" ? "by an ExSIEM agent" : `through ${via}`);

export function ContainmentsCard({ active, lifted, canUndo }: { active: ContainmentItem[]; lifted: ContainmentItem[]; canUndo: boolean }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [asking, setAsking] = useState<ContainmentItem | null>(null);
  const undo = useMutation({
    mutationFn: (c: ContainmentItem) => apiJson<{ detail: string }>(`/api/soar/containments/${c.id}/undo`, "POST", c.canUndo ? {} : { manual: true }),
    onSuccess: (r, c) => {
      toast({ title: c.canUndo ? "Undone" : "Marked re-enabled", description: r.detail });
      void qc.invalidateQueries({ queryKey: ["/api/soar/response-center"] });
    },
    // A failed undo means it is STILL in force — say exactly that, and refresh so the reason shows on the row.
    onError: (e: unknown) => {
      toast({ title: "Still in force", description: e instanceof Error ? e.message : String(e), variant: "destructive" });
      void qc.invalidateQueries({ queryKey: ["/api/soar/response-center"] });
    },
  });

  return (
    <Card data-testid="card-containments">
      <CardHeader>
        <CardTitle className="text-base">In force now</CardTitle>
        <CardDescription>Every isolation, block and disabled account ExSIEM applied that has not been lifted.</CardDescription>
      </CardHeader>
      <CardContent className="text-sm">
        {active.length === 0 ? <p className="text-muted-foreground" data-testid="text-no-containments">Nothing is isolated, blocked or disabled.</p> : (
          <ul className="divide-y" data-testid="list-containments">
            {active.map((c) => (
              <li key={c.id} className="py-3 space-y-1" data-testid={`row-containment-${c.id}`}>
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div>{IN_FORCE[c.verb]} <span className="font-mono break-all">{c.target}</span></div>
                    <div className="text-xs text-muted-foreground break-words">
                      {timeAgo(c.createdAt)} {viaText(c.via)}{c.requestedByName ? ` · asked for by ${c.requestedByName}` : ""}
                      {" · "}{c.expiresAt ? `lifts itself ${formatDateTime(c.expiresAt)}` : "until someone lifts it"}
                    </div>
                    {c.reason && <div className="text-xs text-muted-foreground break-words">{c.reason}</div>}
                    {c.liftDetail && <div className="text-xs text-destructive break-words" data-testid={`text-containment-problem-${c.id}`}>Last attempt to lift it: {c.liftDetail}</div>}
                  </div>
                  {canUndo && (
                    <Button variant="outline" className="min-h-11 shrink-0" disabled={undo.isPending && undo.variables?.id === c.id} onClick={() => setAsking(c)} data-testid={`button-undo-${c.id}`}>
                      {undo.isPending && undo.variables?.id === c.id ? <Loader2 className="h-4 w-4 animate-spin" /> : UNDO_LABEL[c.verb]}
                    </Button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
        {lifted.length > 0 && (
          <div className="mt-3 border-t pt-3" data-testid="list-containments-lifted">
            <p className="mb-1 text-xs font-medium text-muted-foreground">Lifted in the last 7 days</p>
            {lifted.map((c) => (
              <p key={c.id} className="py-1 text-xs text-muted-foreground break-words" data-testid={`row-containment-lifted-${c.id}`}>
                <span className="font-mono">{c.target}</span> — {IN_FORCE[c.verb].toLowerCase()} {timeAgo(c.createdAt)}, lifted {c.liftedAt ? timeAgo(c.liftedAt) : ""} {c.liftedByName ? `by ${c.liftedByName}` : c.liftedBy ? "by a user" : "when its time was up"}
              </p>
            ))}
          </div>
        )}
      </CardContent>

      <AlertDialog open={!!asking} onOpenChange={(o) => { if (!o) setAsking(null); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{asking ? UNDO_LABEL[asking.verb] : ""}</AlertDialogTitle>
            <AlertDialogDescription>{asking ? UNDO_ASK[asking.verb](asking.target) : ""}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Leave it in force</AlertDialogCancel>
            <AlertDialogAction data-testid="button-undo-confirm" onClick={() => { if (asking) undo.mutate(asking); setAsking(null); }}>
              {asking ? UNDO_LABEL[asking.verb] : ""}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
