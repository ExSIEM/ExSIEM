/**
 * One run of a playbook, step by step: what each step did, what it returned,
 * where it stopped and why — with the approval decision, when one is pending,
 * at the top where it can be made.
 *
 * Read from GET /api/soar/executions/:id/detail. Approve, deny and stop go
 * through the existing PATCH /api/soar/executions/:id (separation of duties and
 * the compare-and-swap transition are enforced there).
 */
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useLocation, useParams } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { formatDateTime, formatNumber } from "@/lib/clock";
import { Workflow } from "lucide-react";
import { ApprovalCard, SURFACE_LABEL, triggerSentence, type PlannedStep, type TriggerSummary } from "@/components/response/ApprovalCard";
import { actionName } from "@/pages/response-center";

type StepState = "success" | "failed" | "skipped" | "waiting_approval" | "running" | "not_run";
interface RunStep extends PlannedStep {
  state: StepState; durationMs: number | null; error: string | null;
  output: string | null; outputTruncated: boolean; note: string | null; config: Record<string, unknown>;
}
interface RunDetail {
  id: string; status: string;
  playbook: { id: string; name: string; description: string | null };
  trigger: TriggerSummary; requestedBy: string | null; approvedBy: string | null; approvedAt: string | null;
  createdAt: string | null; startedAt: string | null; completedAt: string | null; durationMs: number | null;
  caseId: string | null; errorMessage: string | null;
  approval: { expiresAt: string | null; canApprove: boolean; cannotApproveReason: string | null } | null;
  canStop: boolean;
  /** Offered on a failed run; `unavailable` says why it cannot be retried from the failed step. */
  retry: { fromStepId: string; fromStepName: string; reuses: number } | { unavailable: string } | null;
  retryOf: string | null;
  totals: { steps: number; done: number; failed: number; skipped: number };
  steps: RunStep[];
}

const STATUS: Record<string, string> = {
  pending: "Queued", waiting_approval: "Waiting for approval", approved: "Approved — starting", running: "Running",
  completed: "Completed", completed_with_errors: "Completed with errors", failed: "Failed", cancelled: "Stopped", rejected: "Denied",
};
const STEP_STATE: Record<StepState, { label: string; dot: string; text: string }> = {
  success: { label: "Done", dot: "bg-emerald-500", text: "text-emerald-600 dark:text-emerald-400" },
  failed: { label: "Failed", dot: "bg-destructive", text: "text-destructive" },
  skipped: { label: "Skipped", dot: "bg-muted-foreground", text: "text-muted-foreground" },
  waiting_approval: { label: "Waiting for approval", dot: "bg-amber-500", text: "text-amber-600 dark:text-amber-400" },
  running: { label: "Running", dot: "bg-primary", text: "text-primary" },
  not_run: { label: "Not run", dot: "border border-muted-foreground bg-transparent", text: "text-muted-foreground" },
};
const duration = (ms: number | null) => ms === null ? "" : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;

export default function ResponseRunPage() {
  const { id } = useParams<{ id: string }>();
  const { toast } = useToast();
  const qc = useQueryClient();
  const [open, setOpen] = useState<string | null>(null);
  const key = [`/api/soar/executions/${id}/detail`];
  const { data: run, isLoading, isError } = useQuery<RunDetail>({
    queryKey: key,
    refetchInterval: (q) => (q.state.data && ["completed", "completed_with_errors", "failed", "cancelled", "rejected"].includes(q.state.data.status) ? false : 4_000),
  });

  const change = useMutation({
    mutationFn: (status: "approved" | "rejected" | "cancelled") => apiJson(`/api/soar/executions/${id}`, "PATCH", { status }),
    onSuccess: (_d, status) => {
      toast({ title: status === "approved" ? "Approved" : status === "rejected" ? "Denied" : "Stopping the run" });
      void qc.invalidateQueries({ queryKey: key });
      void qc.invalidateQueries({ queryKey: ["/api/soar/response-center"] });
    },
    onError: (e: unknown) => toast({ title: "That did not go through", description: e instanceof Error ? e.message : String(e), variant: "destructive" }),
  });

  const [, navigate] = useLocation();
  const retry = useMutation({
    mutationFn: () => apiJson<{ executionId: string | null; status: string; message: string }>(`/api/soar/executions/${id}/retry`, "POST", {}),
    onSuccess: (r) => {
      toast({ title: r.status === "waiting_approval" ? "Retry waiting for approval" : "Retry started", description: r.status === "waiting_approval" ? "This playbook needs approval, so the retry does too." : "Steps that already succeeded are not run again." });
      void qc.invalidateQueries({ queryKey: ["/api/soar/response-center"] });
      if (r.executionId) navigate(`/response/runs/${r.executionId}`);
    },
    onError: (e: unknown) => toast({ title: "The retry was not started", description: e instanceof Error ? e.message : String(e), variant: "destructive" }),
  });

  return (
    <>
      <SIEMNavigation title="Response" icon={Workflow} />
      <PageContainer>
        <div className="text-sm"><Link href="/response" className="text-primary hover:underline" data-testid="link-back-response">Response</Link> <span className="text-muted-foreground">/ Run</span></div>
        {isLoading ? <p className="text-sm text-muted-foreground">Loading…</p> : isError || !run ? (
          <Card><CardContent className="pt-6 text-sm text-muted-foreground" data-testid="text-run-missing">This run does not exist, or belongs to another tenant.</CardContent></Card>
        ) : (
          <>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 space-y-1">
                <h1 className="text-xl font-semibold tracking-tight text-foreground" data-testid="text-run-playbook">{run.playbook.name}</h1>
                <p className="text-sm text-muted-foreground" data-testid="text-run-trigger">
                  {triggerSentence(run.trigger, run.requestedBy)} · {formatDateTime(run.createdAt)}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded border px-2 py-1 text-sm" data-testid="text-run-status">{STATUS[run.status] ?? run.status}</span>
                {run.caseId && <Link href={`/cases/${run.caseId}`}><Button variant="outline" className="min-h-11" data-testid="link-run-case">Open the case</Button></Link>}
                {run.retry && "fromStepId" in run.retry && (
                  <Button className="min-h-11" disabled={retry.isPending} onClick={() => retry.mutate()} data-testid="button-retry-run">
                    {retry.isPending ? "Starting…" : "Retry from the failed step"}
                  </Button>
                )}
                {run.canStop && (
                  <Button variant="outline" className="min-h-11 text-destructive" disabled={change.isPending} onClick={() => change.mutate("cancelled")} data-testid="button-stop-run">Stop the run</Button>
                )}
              </div>
            </div>
            {run.retryOf && (
              <p className="text-sm text-muted-foreground" data-testid="text-run-retry-of">
                A retry of <Link href={`/response/runs/${run.retryOf}`} className="text-primary hover:underline">an earlier run</Link> — steps that had already succeeded there were not run again.
              </p>
            )}
            {run.retry && "fromStepId" in run.retry && (
              <p className="text-sm text-muted-foreground" data-testid="text-run-retry-plan">
                Retrying starts at “{run.retry.fromStepName}”. {run.retry.reuses === 0 ? "No earlier step is skipped." : `${run.retry.reuses} earlier step${run.retry.reuses === 1 ? "" : "s"} that already succeeded will not run again.`}
              </p>
            )}
            {run.retry && "unavailable" in run.retry && (
              <p className="text-sm text-muted-foreground" data-testid="text-run-retry-unavailable">{run.retry.unavailable}</p>
            )}

            {run.approval && (
              <ApprovalCard
                onRunPage busy={change.isPending}
                onDecide={(_id, status) => change.mutate(status)}
                item={{
                  id: run.id, playbookId: run.playbook.id, playbookName: "Approval needed before anything runs",
                  waitingSince: run.createdAt, expiresAt: run.approval.expiresAt, trigger: run.trigger, requestedBy: run.requestedBy,
                  canApprove: run.approval.canApprove, cannotApproveReason: run.approval.cannotApproveReason,
                  steps: run.steps, containmentSteps: run.steps.filter((s) => s.surface === "containment").length,
                  externalSteps: 0, caseId: null,
                }}
              />
            )}

            <div className="grid gap-6 lg:grid-cols-3">
              <section className="lg:col-span-2 min-w-0" aria-label="Steps">
                <ol className="space-y-0" data-testid="list-run-steps">
                  {run.steps.length === 0 && <li className="text-sm text-muted-foreground">This playbook has no steps.</li>}
                  {run.steps.map((s, i) => {
                    const st = STEP_STATE[s.state];
                    const isOpen = open === s.id;
                    const hasDetail = !!s.output || Object.keys(s.config).length > 0;
                    return (
                      <li key={s.id} className="flex gap-4" data-testid={`step-${i + 1}`} data-state={s.state}>
                        <div className="flex w-4 flex-col items-center" aria-hidden="true">
                          <span className={`mt-1.5 h-3 w-3 shrink-0 rounded-full ${st.dot}`} />
                          {i < run.steps.length - 1 && <span className="w-px flex-1 bg-border" />}
                        </div>
                        <div className="min-w-0 flex-1 space-y-1 pb-5">
                          <div className="flex flex-wrap items-baseline justify-between gap-2">
                            <span className={`font-medium ${s.state === "not_run" ? "text-muted-foreground" : "text-foreground"}`}>{i + 1} · {s.name}</span>
                            <span className={`text-xs ${st.text}`} data-testid={`text-step-state-${i + 1}`}>{st.label}{s.durationMs !== null && s.state !== "skipped" ? ` · ${duration(s.durationMs)}` : ""}</span>
                          </div>
                          <div className="text-xs text-muted-foreground">{actionName(s.actionType)} · {SURFACE_LABEL[s.surface]}</div>
                          {s.error && <p className="break-words text-sm text-destructive" data-testid={`text-step-error-${i + 1}`}>{s.error}</p>}
                          {s.note && <p className="break-words text-sm text-muted-foreground" data-testid={`text-step-note-${i + 1}`}>{s.note}</p>}
                          {hasDetail && (
                            <button type="button" className="py-1 text-sm text-primary hover:underline" onClick={() => setOpen(isOpen ? null : s.id)} aria-expanded={isOpen} data-testid={`button-step-detail-${i + 1}`}>
                              {isOpen ? "Hide detail" : s.output ? "What it returned" : "How it is configured"}
                            </button>
                          )}
                          {isOpen && (
                            <div className="space-y-2" data-testid={`panel-step-detail-${i + 1}`}>
                              {s.output && (
                                <div>
                                  <div className="text-xs text-muted-foreground">Returned{s.outputTruncated ? " (the first part)" : ""}</div>
                                  <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded border bg-muted/40 p-2 text-xs">{s.output}</pre>
                                </div>
                              )}
                              {Object.keys(s.config).length > 0 && (
                                <div>
                                  <div className="text-xs text-muted-foreground">Configured as (secrets hidden)</div>
                                  <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded border bg-muted/40 p-2 text-xs">{JSON.stringify(s.config, null, 2)}</pre>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ol>
              </section>

              <aside className="space-y-4 min-w-0" aria-label="About this run">
                <Card>
                  <CardHeader><CardTitle className="text-base">So far</CardTitle></CardHeader>
                  <CardContent className="space-y-1 text-sm" data-testid="panel-run-totals">
                    <div className="flex justify-between gap-3"><span>Steps done</span><span>{formatNumber(run.totals.done)} of {formatNumber(run.totals.steps)}</span></div>
                    <div className="flex justify-between gap-3"><span>Failed</span><span className={run.totals.failed ? "text-destructive" : ""}>{formatNumber(run.totals.failed)}</span></div>
                    <div className="flex justify-between gap-3"><span>Skipped</span><span>{formatNumber(run.totals.skipped)}</span></div>
                    {run.durationMs !== null && <div className="flex justify-between gap-3"><span>Took</span><span>{duration(run.durationMs)}</span></div>}
                    {run.errorMessage && <p className="break-words pt-2 text-destructive" data-testid="text-run-error">{run.errorMessage}</p>}
                  </CardContent>
                </Card>
                <Card>
                  <CardHeader><CardTitle className="text-base">What started it</CardTitle></CardHeader>
                  <CardContent className="space-y-1 text-sm" data-testid="panel-run-trigger">
                    <p>{triggerSentence(run.trigger, run.requestedBy)}</p>
                    {run.trigger.facts.map((f) => <div key={f.label} className="flex justify-between gap-3"><span className="text-muted-foreground">{f.label}</span><span className="font-mono text-xs break-all">{f.value}</span></div>)}
                  </CardContent>
                </Card>
                <Card>
                  <CardHeader><CardTitle className="text-base">Who decided</CardTitle></CardHeader>
                  <CardContent className="space-y-1 text-sm" data-testid="panel-run-people">
                    <div className="flex justify-between gap-3"><span className="text-muted-foreground">Requested by</span><span>{run.requestedBy ?? "A trigger, not a person"}</span></div>
                    <div className="flex justify-between gap-3"><span className="text-muted-foreground">Approved by</span><span>{run.approvedBy ? `${run.approvedBy} · ${formatDateTime(run.approvedAt)}` : run.status === "waiting_approval" ? "Not yet" : run.status === "rejected" ? "Denied — it did not run" : "No approval was needed"}</span></div>
                  </CardContent>
                </Card>
              </aside>
            </div>
          </>
        )}
      </PageContainer>
    </>
  );
}
