/**
 * Tune from the case you are looking at, with the cost shown before you commit.
 *
 * The rules this creates already worked — server/suppressionEngine.ts is
 * consulted before an alert is created, so a suppressed pattern never becomes
 * an alert, an offense or a case. What did not exist was a way to reach it from
 * an investigation. Tuning meant leaving the case, opening a settings page, and
 * retyping a field, an operator and a value from memory; so the person who KNEW
 * it was noise was the person with no spare five minutes, and the noise stayed.
 *
 * WHAT THIS SHOWS THAT A RULE BUILDER CANNOT. Each candidate is measured
 * against real history before it exists: how many events it would have matched
 * in the window, and how many OTHER open cases rest on those events. That
 * second number is the one that decides whether a tuning is a tuning or an
 * outage, and it is the number a hand-written rule never carries.
 *
 * THREE THINGS IT WILL NOT DO.
 *   · It will not call a proposal safe. It prints the counts and the window and
 *     lets the analyst decide; "narrow" is derived from those numbers, never
 *     asserted.
 *   · It will not hide a proposal that matched nothing — that means the rule is
 *     inert, which is a warning, not a reassurance.
 *   · It will not let the queue's own role boundary be crossed quietly. An
 *     analyst can propose; applying needs a content developer, and when the
 *     server says so this offers the proposal as text to hand over rather than
 *     failing with a raw 403.
 *
 * #StumpIndustriesLLC;)
 */
import { useEffect, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { VolumeX, ShieldCheck, AlertTriangle, Copy, Check, Loader2 } from "lucide-react";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { cn } from "@/lib/utils";
import { formatNumber } from "@/lib/clock";

export interface TuningCondition { field: string; operator: string; value: string }
export interface TuningProposal {
  key: string;
  title: string;
  rationale: string;
  conditions: TuningCondition[];
  matchedEvents: number;
  capped: boolean;
  affectedOpenCases: number;
  affectedCaseTitles: string[];
  risk: "narrow" | "broad" | "inert";
  caveat: string | null;
}
export interface TuningProposalSet {
  event: { via: string } | null;
  sampleWindowDays: number;
  proposals: TuningProposal[];
  unavailable: string | null;
}

const RISK_STYLE: Record<TuningProposal["risk"], string> = {
  narrow: "border-emerald-500/40 text-emerald-700 dark:text-emerald-300",
  broad: "border-amber-500/50 text-amber-700 dark:text-amber-300",
  inert: "border-muted-foreground/40 text-muted-foreground",
};

const asQuery = (c: TuningCondition[]) => c.map((x) => `${x.field} ${x.operator} "${x.value}"`).join(" AND ");

/** Expiry choices for a tuned suppression; 0 is "permanent" and must be chosen, never defaulted. */
export const TUNE_DURATION_OPTIONS: Array<{ minutes: number; label: string }> = [
  { minutes: 7 * 24 * 60, label: "7 days" },
  { minutes: 30 * 24 * 60, label: "30 days" },
  { minutes: 90 * 24 * 60, label: "90 days" },
  { minutes: 0, label: "Permanent (never expires)" },
];
export const TUNE_DEFAULT_DURATION_MINUTES = 30 * 24 * 60;

export function TuneDialog({
  open,
  onClose,
  /** Where the proposals come from, e.g. `/api/cases/<id>/tuning-proposals`. */
  proposalsUrl,
  /** Named in the created rule so the audit trail says where the decision was made. */
  originLabel,
  /**
   * The object being tuned from. Sent with the rule so the SERVER writes the
   * decision onto that object's timeline — a case activity or an offense note.
   * The label above is prose inside the rule; this is the record you can ask a
   * case for while you are working it.
   */
  originCaseId,
  originOffenseId,
}: {
  open: boolean;
  onClose: () => void;
  proposalsUrl: string;
  originLabel: string;
  originCaseId?: string;
  originOffenseId?: string;
}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [data, setData] = useState<TuningProposalSet | null>(null);
  const [loading, setLoading] = useState(false);
  const [chosen, setChosen] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  // How long the suppression lasts. Every rule tuned here used to be created
  // PERMANENT (suppressDurationMinutes hard-coded to 0), which is the one
  // choice a tuning made mid-investigation should not make silently; 30 days
  // is the default and "permanent" is a choice the analyst makes on purpose.
  const [durationMinutes, setDurationMinutes] = useState<number>(TUNE_DEFAULT_DURATION_MINUTES);
  const [copied, setCopied] = useState(false);
  const [handover, setHandover] = useState<string | null>(null);

  // Proposals are computed on demand — they read history, so they are not
  // something to fetch on every case render — and EVERY open computes them
  // again.
  //
  // This used to be a fetch in the render body guarded by
  // `if (open && !data && !loading)`, with the reset hanging off Radix's
  // onOpenChange. onOpenChange fires for Escape, the overlay and a DialogClose;
  // it does NOT fire when the PARENT sets open={false}, which is exactly what
  // the Cancel button and the success handler both do. So the state outlived
  // the close, and the guard then refused to reload because `data` was still
  // set: reopening showed the previous proposal set — counts measured minutes
  // ago, against rows that have since moved — with the previously chosen
  // candidate still selected, the previous justification still in the box and
  // the Create button live. One more click wrote a second rule carrying those
  // stale numbers in its description, which is the one field anyone reads
  // months later to decide whether the rule still earns its place.
  useEffect(() => {
    if (!open) {
      setData(null);
      setChosen(null);
      setHandover(null);
      setReason("");
      setCopied(false);
      return;
    }
    // A close (or a switch to another object) while the request is in flight
    // must not land its answer on the next open's blank slate.
    let cancelled = false;
    setLoading(true);
    apiJson<TuningProposalSet>(proposalsUrl, "POST", {})
      .then((d) => { if (!cancelled) setData(d); })
      .catch((e: any) => {
        if (!cancelled) toast({ title: "Could not build proposals", description: e?.message ?? String(e), variant: "destructive" });
      })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
    // Deliberately keyed on those two alone: `toast` is a stable dispatcher
    // from the toast store, and the request depends on which object is being
    // tuned and on nothing else. (This repo does not enable
    // react-hooks/exhaustive-deps — a disable directive for a rule the config
    // never loads is itself a lint error.)
  }, [open, proposalsUrl]);

  const create = useMutation({
    mutationFn: async (p: TuningProposal) =>
      apiJson("/api/siem/suppression-rules", "POST", {
        name: `${p.title} — tuned from ${originLabel}`,
        description: `${p.rationale} Proposed from ${originLabel}; ${p.matchedEvents} matching events in the last ${data?.sampleWindowDays ?? 7} days at the time it was created.`,
        conditions: p.conditions,
        suppressDurationMinutes: durationMinutes,
        reason: reason.trim() || `Tuned from ${originLabel}`,
        originCaseId,
        originOffenseId,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["/api/siem/suppression-rules"] });
      toast({ title: "Suppression rule created", description: "New matching events stop alerting. Existing cases are untouched." });
      onClose();
    },
    onError: (e: any) => {
      const msg = String(e?.message ?? e);
      // The role boundary is real and worth stating rather than swallowing.
      if (/^403/.test(msg)) {
        const p = data?.proposals.find((x) => x.key === chosen);
        setHandover(p ? asQuery(p.conditions) : null);
      } else {
        toast({ title: "Could not create the rule", description: msg, variant: "destructive" });
      }
    },
  });

  const selected = data?.proposals.find((p) => p.key === chosen) ?? null;

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!o) onClose(); }}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <VolumeX className="h-5 w-5 text-amber-600" /> Tune this out
          </DialogTitle>
          <DialogDescription>
            {data?.event
              ? <>Built from {data.event.via}. Every option below was checked against the last {data.sampleWindowDays} days before it was offered.</>
              : <>Suppression stops matching events before they become alerts, so nothing downstream is created. Existing cases are never touched.</>}
          </DialogDescription>
        </DialogHeader>

        {loading && (
          <div className="flex justify-center py-8" data-testid="tune-loading">
            <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
          </div>
        )}

        {!loading && data?.unavailable && (
          <p className="text-sm text-muted-foreground py-4" data-testid="text-tune-unavailable">{data.unavailable}</p>
        )}

        {!loading && data && data.proposals.length > 0 && (
          <div className="space-y-2 max-h-[22rem] overflow-y-auto pr-1">
            {data.proposals.map((p) => (
              <button
                key={p.key}
                type="button"
                onClick={() => setChosen(p.key)}
                data-testid={`tune-proposal-${p.key}`}
                className={cn(
                  "w-full text-left rounded-md border p-3 space-y-1 transition-colors",
                  chosen === p.key ? "border-primary bg-muted/60" : "hover:bg-muted/40",
                )}
              >
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-medium text-sm">{p.title}</span>
                  <Badge variant="outline" className={cn("text-[10px]", RISK_STYLE[p.risk])}>{p.risk}</Badge>
                </div>
                <p className="text-xs text-muted-foreground">{p.rationale}</p>
                <p className="text-xs font-mono text-foreground/70 break-all">{asQuery(p.conditions)}</p>
                {/* The blast radius, always with its window attached. */}
                <p className="text-xs" data-testid={`tune-radius-${p.key}`}>
                  <span className="font-medium">{formatNumber(p.matchedEvents)}{p.capped ? "+" : ""}</span>
                  {" "}event{p.matchedEvents === 1 ? "" : "s"} in the last {data.sampleWindowDays} days
                  {p.affectedOpenCases > 0 && (
                    <span className="text-amber-700 dark:text-amber-300">
                      {" · "}{p.affectedOpenCases} other open case{p.affectedOpenCases === 1 ? "" : "s"} would not exist
                    </span>
                  )}
                </p>
                {p.caveat && (
                  <p className="text-xs flex items-start gap-1 text-amber-700 dark:text-amber-300" data-testid={`tune-caveat-${p.key}`}>
                    <AlertTriangle className="h-3 w-3 mt-0.5 shrink-0" /> {p.caveat}
                  </p>
                )}
              </button>
            ))}
          </div>
        )}

        {handover && (
          <div className="rounded-md border p-3 space-y-2" data-testid="panel-tune-handover">
            <p className="text-sm font-medium">You can propose this; applying it needs a content developer.</p>
            <p className="text-xs text-muted-foreground">Send them this and they can create it in one step:</p>
            <p className="text-xs font-mono break-all bg-muted p-2 rounded">{handover}</p>
            <Button
              variant="outline" size="sm" data-testid="button-copy-tune-handover"
              onClick={() => void copyText(handover).then((done) => { if (done) { setCopied(true); setTimeout(() => setCopied(false), 1500); } })}
            >
              {copied ? <Check className="h-3 w-3 mr-1" /> : <Copy className="h-3 w-3 mr-1" />} Copy
            </Button>
          </div>
        )}

        {selected && !handover && (
          <div className="space-y-2">
            <div className="space-y-1">
              <label className="text-xs font-medium" htmlFor="tune-reason">Why is this noise? (kept on the rule)</label>
              <Input
                id="tune-reason" value={reason} onChange={(e) => setReason(e.target.value)}
                placeholder="e.g. backup service account, expected during the nightly window"
                data-testid="input-tune-reason"
              />
            </div>
            <div className="space-y-1">
              <label className="text-xs font-medium" htmlFor="tune-duration">For how long? (the rule expires on its own; extend it from Suppression Rules)</label>
              <select
                id="tune-duration"
                className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                value={durationMinutes}
                onChange={(e) => setDurationMinutes(Number(e.target.value))}
                data-testid="select-tune-duration"
              >
                {TUNE_DURATION_OPTIONS.map((o) => (
                  <option key={o.minutes} value={o.minutes}>{o.label}</option>
                ))}
              </select>
            </div>
          </div>
        )}

        <DialogFooter>
          <Button variant="outline" onClick={onClose} data-testid="button-tune-cancel">Cancel</Button>
          <Button
            disabled={!selected || create.isPending || Boolean(handover)}
            onClick={() => selected && create.mutate(selected)}
            data-testid="button-tune-create"
          >
            <ShieldCheck className="h-4 w-4 mr-2" />
            {create.isPending ? "Creating…" : "Create suppression rule"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
