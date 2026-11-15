/**
 * Response — what is waiting for a person, what is running, and what
 * automation did today.
 *
 * The playbook library (SOAR Playbooks) is where automation is written. This is
 * where it is watched and decided: approvals first, each saying what approving
 * it will do — including any containment held because it landed on a protected
 * asset, and the list of those assets; then the runs in flight; then the last day in numbers, the kinds
 * of alert nothing answers, and how each kind of action has been going.
 *
 * Everything shown is read from the run and alert tables by
 * GET /api/soar/response-center — no number here is estimated.
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { PageHeader } from "@/components/layout/PageHeader";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { useRole } from "@/hooks/useRole";
import { apiJson } from "@/lib/queryClient";
import { formatNumber } from "@/lib/clock";
import { timeAgo } from "@/lib/safeDate";
import { Workflow } from "lucide-react";
import { ContainmentsCard, type ContainmentItem } from "@/components/response/ContainmentsCard";
import { HeldActionCard, ProtectedAssetsCard, HELD_VERB, heldOutcomeLine, type HeldItem } from "@/components/response/ProtectedAssets";
import { ApprovalCard, SURFACE_LABEL, triggerSentence, type ApprovalItem, type Surface, type TriggerSummary } from "@/components/response/ApprovalCard";

interface RunningItem {
  id: string; playbookId: string; playbookName: string; status: string;
  currentStep: number; totalSteps: number; startedAt: string | null; trigger: TriggerSummary;
}
interface ResponseCenter {
  generatedAt: string;
  approvals: ApprovalItem[];
  running: RunningItem[];
  /** Containments not run because the target is protected — waiting for a second person. */
  held: HeldItem[];
  heldRecent: HeldItem[];
  protectedAssets: number;
  /** Isolations, blocks and disabled accounts in force, and those lifted lately. */
  containments: ContainmentItem[];
  containmentsLifted: ContainmentItem[];
  day: {
    since: string;
    runs: { total: number; completed: number; failed: number; cancelled: number; rejected: number };
    failures: { message: string; count: number }[];
    alerts: { total: number; withRun: number };
  };
  coverage: { title: string; count: number; severity: string | null }[];
  actions: { actionType: string; surface: Surface; ok: number; failed: number; lastError: string | null }[];
}

const RUN_STATE: Record<string, string> = { pending: "Queued", running: "Running", approved: "Approved — starting" };
/** `block_ip` → `Block ip`: the action's own name, readable, not a made-up label. */
export const actionName = (t: string) => { const s = t.replace(/_/g, " "); return s.charAt(0).toUpperCase() + s.slice(1); };

export default function ResponseCenterPage() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const { isContentDev, isAdmin, isAnalyst } = useRole();
  const { data, isLoading, isError } = useQuery<ResponseCenter>({ queryKey: ["/api/soar/response-center"], refetchInterval: 15_000 });

  const decide = useMutation({
    mutationFn: ({ id, status }: { id: string; status: "approved" | "rejected" }) => apiJson(`/api/soar/executions/${id}`, "PATCH", { status }),
    onSuccess: (_d, v) => {
      toast(v.status === "approved" ? { title: "Approved", description: "The playbook is running." } : { title: "Denied", description: "The run will not execute." });
      void qc.invalidateQueries({ queryKey: ["/api/soar/response-center"] });
      void qc.invalidateQueries({ queryKey: ["/api/soar/executions"] });
    },
    onError: (e: unknown) => toast({ title: "That did not go through", description: e instanceof Error ? e.message : String(e), variant: "destructive" }),
  });

  const decideHeld = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "approve" | "reject" }) => apiJson<HeldItem>(`/api/soar/held-actions/${id}/decide`, "POST", { decision }),
    onSuccess: (h, v) => {
      if (v.decision === "reject") toast({ title: "Not run", description: "The action was closed without running." });
      else if (h.outcome?.effected) toast({ title: "Approved — it ran", description: h.outcome.detail });
      else toast({ title: "Approved, but it did not take effect", description: h.outcome?.detail ?? "No outcome was reported.", variant: "destructive" });
      void qc.invalidateQueries({ queryKey: ["/api/soar/response-center"] });
    },
    onError: (e: unknown) => toast({ title: "That did not go through", description: e instanceof Error ? e.message : String(e), variant: "destructive" }),
  });

  const day = data?.day;
  const waitingCount = (data?.approvals.length ?? 0) + (data?.held.length ?? 0);
  const pct = day && day.alerts.total > 0 ? Math.round((100 * day.alerts.withRun) / day.alerts.total) : null;
  const most = data?.coverage[0]?.count ?? 0;

  return (
    <>
      <SIEMNavigation title="Response" icon={Workflow} />
      <PageContainer>
        <PageHeader
          title="Response" icon={Workflow}
          description="What is waiting for a person, what is running, and what automation did in the last 24 hours."
          actions={isContentDev ? <Link href="/soar-playbooks"><Button variant="outline" data-testid="link-playbook-library">Playbook library</Button></Link> : undefined}
        />

        {isLoading ? <p className="text-sm text-muted-foreground">Loading…</p> : isError || !data ? (
          <Card><CardContent className="pt-6 text-sm text-muted-foreground" data-testid="text-response-unavailable">The response view could not be loaded.</CardContent></Card>
        ) : (
          <>
            <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
              <Card><CardContent className="pt-6">
                <div className={`text-2xl font-bold ${waitingCount ? "text-amber-600 dark:text-amber-400" : ""}`} data-testid="text-count-approvals">{formatNumber(waitingCount)}</div>
                <p className="text-xs text-muted-foreground">Waiting for approval{data.held.length ? ` · ${formatNumber(data.held.length)} on a protected asset` : data.approvals[0]?.waitingSince ? ` · oldest ${timeAgo(data.approvals[0].waitingSince)}` : ""}</p>
              </CardContent></Card>
              <Card><CardContent className="pt-6">
                <div className="text-2xl font-bold" data-testid="text-count-running">{formatNumber(data.running.length)}</div>
                <p className="text-xs text-muted-foreground">Running now</p>
              </CardContent></Card>
              <Card><CardContent className="pt-6">
                <div className="text-2xl font-bold" data-testid="text-count-alerts-with-run">
                  {formatNumber(day!.alerts.withRun)} <span className="text-sm font-normal text-muted-foreground">of {formatNumber(day!.alerts.total)}</span>
                </div>
                <p className="text-xs text-muted-foreground">Alerts a playbook ran for, 24 h{pct !== null ? ` · ${pct}%` : ""}</p>
              </CardContent></Card>
              <Card><CardContent className="pt-6">
                <div className={`text-2xl font-bold ${day!.runs.failed ? "text-destructive" : ""}`} data-testid="text-count-failed">{formatNumber(day!.runs.failed)}</div>
                <p className="text-xs text-muted-foreground">Failed runs, 24 h · of {formatNumber(day!.runs.total)}</p>
              </CardContent></Card>
            </div>

            <div className="grid gap-6 lg:grid-cols-5">
              <div className="space-y-6 lg:col-span-3 min-w-0">
                <section className="space-y-3" aria-label="Waiting for you">
                  <h2 className="text-base font-semibold text-foreground">Waiting for approval</h2>
                  {data.held.map((h) => (
                    <HeldActionCard key={h.id} item={h} busy={decideHeld.isPending && decideHeld.variables?.id === h.id} onDecide={(id, decision) => decideHeld.mutate({ id, decision })} />
                  ))}
                  {waitingCount === 0 ? (
                    <Card><CardContent className="pt-6 text-sm text-muted-foreground" data-testid="text-no-approvals">Nothing is waiting for approval.</CardContent></Card>
                  ) : data.approvals.map((a) => (
                    <ApprovalCard key={a.id} item={a} busy={decide.isPending && decide.variables?.id === a.id} onDecide={(id, status) => decide.mutate({ id, status })} />
                  ))}
                </section>

                <ContainmentsCard active={data.containments} lifted={data.containmentsLifted} canUndo={isAnalyst} />

                <section className="space-y-3" aria-label="Running now">
                  <h2 className="text-base font-semibold text-foreground">Running now</h2>
                  <Card><CardContent className="pt-6">
                    {data.running.length === 0 ? <p className="text-sm text-muted-foreground" data-testid="text-no-running">No playbook is running.</p> : (
                      <div className="overflow-x-auto">
                        <table className="w-full text-sm" data-testid="table-running">
                          <thead><tr className="border-b text-left text-muted-foreground">
                            <th className="py-2 pr-4 font-medium">Playbook</th><th className="py-2 pr-4 font-medium">Started</th><th className="py-2 pr-4 font-medium">Step</th><th className="py-2 pr-4 font-medium">State</th>
                          </tr></thead>
                          <tbody>
                            {data.running.map((r) => (
                              <tr key={r.id} className="border-b last:border-0" data-testid={`row-running-${r.id}`}>
                                <td className="py-3 pr-4"><Link href={`/response/runs/${r.id}`} className="text-primary hover:underline">{r.playbookName}</Link></td>
                                <td className="py-3 pr-4 text-muted-foreground">{triggerSentence(r.trigger, null).replace(/^Started /, "")}</td>
                                <td className="py-3 pr-4">{r.totalSteps ? `${Math.min(r.currentStep + 1, r.totalSteps)} of ${r.totalSteps}` : "—"}</td>
                                <td className="py-3 pr-4">{RUN_STATE[r.status] ?? r.status}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </CardContent></Card>
                </section>

                {day!.failures.length > 0 && (
                  <section className="space-y-3" aria-label="Why runs failed">
                    <h2 className="text-base font-semibold text-foreground">Why runs failed, 24 h</h2>
                    <Card><CardContent className="pt-6 space-y-2 text-sm" data-testid="list-failures">
                      {day!.failures.map((f) => (
                        <div key={f.message} className="flex items-baseline justify-between gap-3">
                          <span className="min-w-0 break-words">{f.message}</span><span className="shrink-0 text-muted-foreground">{formatNumber(f.count)}</span>
                        </div>
                      ))}
                    </CardContent></Card>
                  </section>
                )}
              </div>

              <div className="space-y-6 lg:col-span-2 min-w-0">
                <ProtectedAssetsCard canEdit={isAdmin} />
                {data.heldRecent.length > 0 && (
                  <Card>
                    <CardHeader>
                      <CardTitle className="text-base">Held actions, last 7 days</CardTitle>
                      <CardDescription>What happened to each containment that landed on a protected asset.</CardDescription>
                    </CardHeader>
                    <CardContent className="text-sm" data-testid="list-held-recent">
                      {data.heldRecent.map((h) => (
                        <div key={h.id} className="border-b py-3 last:border-0" data-testid={`row-held-recent-${h.id}`}>
                          <div>{HELD_VERB[h.verb]} <span className="font-mono break-all">{h.target}</span></div>
                          <p className="mt-1 break-words text-xs text-muted-foreground">{heldOutcomeLine(h)}</p>
                        </div>
                      ))}
                    </CardContent>
                  </Card>
                )}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Alerts no playbook answered</CardTitle>
                    <CardDescription>Kinds of alert from the last 7 days that no playbook ran for, by how many there were.</CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-3 text-sm" data-testid="list-coverage">
                    {data.coverage.length === 0 ? <p className="text-muted-foreground" data-testid="text-no-coverage-gaps">Every alert of the last 7 days had a playbook run, or there were none.</p> : data.coverage.map((c) => (
                      <div key={c.title} className="space-y-1" data-testid="row-coverage">
                        <div className="flex items-baseline justify-between gap-3"><span className="min-w-0 break-words">{c.title}</span><span className="shrink-0 text-muted-foreground">{formatNumber(c.count)}</span></div>
                        <div className="h-1.5 rounded bg-muted"><div className="h-1.5 rounded bg-primary" style={{ width: `${most ? Math.max(4, Math.round((100 * c.count) / most)) : 0}%` }} /></div>
                      </div>
                    ))}
                    {isContentDev && data.coverage.length > 0 && (
                      <Link href="/soar-playbooks" className="inline-block py-2 text-primary hover:underline">Write a playbook for one of these</Link>
                    )}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">How each action went, 24 h</CardTitle>
                    <CardDescription>Counted from the steps playbooks ran — a failing connector shows here first.</CardDescription>
                  </CardHeader>
                  <CardContent className="text-sm" data-testid="list-actions">
                    {data.actions.length === 0 ? <p className="text-muted-foreground" data-testid="text-no-actions">No step has run in the last 24 hours.</p> : data.actions.map((a) => (
                      <div key={a.actionType} className="border-b py-3 last:border-0" data-testid={`row-action-${a.actionType}`}>
                        <div className="flex items-baseline justify-between gap-3">
                          <span>{actionName(a.actionType)} <span className="text-xs text-muted-foreground">· {SURFACE_LABEL[a.surface]}</span></span>
                          <span className={`shrink-0 ${a.failed ? "text-destructive" : "text-muted-foreground"}`}>
                            {a.failed ? `${formatNumber(a.failed)} failed · ` : ""}{formatNumber(a.ok)} worked
                          </span>
                        </div>
                        {a.failed > 0 && a.lastError && <p className="mt-1 break-words text-xs text-muted-foreground">{a.lastError}</p>}
                      </div>
                    ))}
                  </CardContent>
                </Card>
              </div>
            </div>
          </>
        )}
      </PageContainer>
    </>
  );
}
