/**
 * "Which model should this box run?" — answered in the console, and installable.
 *
 * The server ranks the model catalog against the detected hardware without
 * benchmarking anything (see server/aiModelRecommender). This surfaces the answer
 * and, when the best model is not yet present, offers to pull it.
 *
 * Two deliberate choices about how the numbers are presented:
 *
 *  - Every figure is shown as an ESTIMATE with its basis available. The estimates
 *    are good, but they are arithmetic over published specifications, not
 *    measurements of this machine, and a console that renders them as measurements
 *    is lying by typography. When the hardware was not recognised, the panel says
 *    so at the top rather than quietly presenting a conservative floor.
 *
 *  - Models that DON'T fit are listed, with the reason. Hiding them invites the
 *    question "why isn't the 70B here?" — which is exactly the question the whole
 *    feature exists to answer.
 */
import { useEffect, useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { useRole } from "@/hooks/useRole";
import { apiJson } from "@/lib/queryClient";
import { Cpu, Download, Gauge, HardDrive, Info, Sparkles, AlertTriangle, CheckCircle2, XCircle } from "lucide-react";

interface RecModel {
  tag: string;
  displayName: string;
  family: string;
  paramsB: number;
  quantization: string;
  quality: number;
  goodFor: string[];
  siemNotes: string;
  downloadGb: number;
  score: number | null;
  needsGb: number;
  usableContext: number;
  nativeContext: number;
  tokensPerSec: number;
  placement: "gpu" | "cpu" | "none";
  fits: boolean;
  installed: boolean;
  /** Registered AND enabled. null when the server did not say. */
  enabled: boolean | null;
  reasons: string[];
  assumptions: string[];
}

interface RecResponse {
  hardware: {
    cpu: string | null; cores: number | null; ramGb: number;
    gpus: Array<{ name: string; vendor: string; vramGb: number }>;
    bandwidthGBps: number; bandwidthBasis: string;
    /** A GPU is present but offers no VRAM a model can be placed in. */
    noUsableVram?: boolean;
  };
  estimatesAreConservative: boolean;
  best: RecModel | null;
  bestNotInstalled: RecModel | null;
  ranked: RecModel[];
  rejected: RecModel[];
  catalogSize: number;
}

interface InstallJob {
  // "done" = downloaded AND registered for this tenant. "downloaded" = on the AI
  // service but not registered (registrationError says why). Both are final.
  id: string; tag: string; status: "queued" | "downloading" | "verifying" | "registering" | "done" | "downloaded" | "failed";
  percent: number | null; downloadedBytes: number; totalBytes: number; phase: string; error?: string;
  registration?: "pending" | "done" | "failed" | "skipped"; registrationError?: string;
}
const isFinal = (s?: string) => s === "done" || s === "downloaded" || s === "failed";

const fmtCtx = (t: number) => `${Math.round(t / 1024)}k`;
const fmtGb = (g: number) => `${g.toFixed(1)} GB`;

export default function ModelRecommendation() {
  const { toast } = useToast();
  // Installing pulls a model into the ONE Ollama instance every tenant shares: superadmin only (2.1405.0).
  const { role } = useRole();
  const canInstall = role === "superadmin";
  const installTitle = canInstall ? undefined : "Only a superadmin can install models into the shared AI service";
  const queryClient = useQueryClient();
  const [jobId, setJobId] = useState<string | null>(null);
  const [confirmTag, setConfirmTag] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);
  const [showAssumptions, setShowAssumptions] = useState(false);

  const { data, isLoading, error } = useQuery<RecResponse>({
    queryKey: ["/api/ai/model-recommendations"],
  });

  // Poll only while a pull is live, and stop the moment it settles.
  const { data: jobData } = useQuery<{ job: InstallJob }>({
    queryKey: [`/api/ai/models/install/${jobId}`],
    enabled: !!jobId,
    refetchInterval: (q) => {
      const s = (q.state.data as any)?.job?.status;
      return isFinal(s) ? false : 1500;
    },
  });
  const job = jobData?.job;

  const install = useMutation({
    mutationFn: (tag: string) => apiJson<{ job: InstallJob }>("/api/ai/models/install", "POST", { tag }),
    onSuccess: (res) => {
      setJobId(res.job.id);
      setConfirmTag(null);
      toast({ title: "Download started", description: `Pulling ${res.job.tag}. This continues in the background.` });
    },
    onError: (e: any) => {
      setConfirmTag(null);
      toast({ title: "Could not start the download", description: String(e?.message ?? e), variant: "destructive" });
    },
  });

  // Settle a finished pull in an EFFECT, not during render. Calling setState and
  // firing a toast from the render body queues a second render from inside the
  // first, which React warns about and which fired the toast repeatedly.
  const jobStatus = job?.status;
  const jobTag = job?.tag;
  useEffect(() => {
    if (!jobId || jobStatus !== "done") return;
    queryClient.invalidateQueries({ queryKey: ["/api/ai-models"] });
    queryClient.invalidateQueries({ queryKey: ["/api/ai/model-recommendations"] });
    setJobId(null);
    // Said only for "done", which the server reaches only after reading the
    // registered model back. It used to be said for any finished download.
    toast({ title: "Model installed", description: `${jobTag} is registered and ready.` });
  }, [jobId, jobStatus, jobTag, queryClient, toast]);

  // A download that finished without being registered: register it again
  // without downloading it again.
  const registerAgain = useMutation({
    mutationFn: (id: string) => apiJson<{ job: InstallJob }>(`/api/ai/models/install/${id}/register`, "POST", {}),
    onSuccess: (res) => {
      queryClient.setQueryData([`/api/ai/models/install/${res.job.id}`], res);
      if (res.job.status !== "done") {
        toast({ title: "Still not registered", description: res.job.registrationError ?? "Registration did not complete.", variant: "destructive" });
      }
    },
    onError: (e: any) => toast({ title: "Could not register the model", description: String(e?.message ?? e), variant: "destructive" }),
  });

  if (isLoading) {
    return (
      <Card data-testid="card-model-recommendation">
        <CardHeader><CardTitle className="flex items-center gap-2"><Sparkles className="h-5 w-5" /> Sizing models against this hardware…</CardTitle></CardHeader>
      </Card>
    );
  }
  if (error || !data) {
    return (
      <Card data-testid="card-model-recommendation">
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><AlertTriangle className="h-5 w-5 text-amber-500" /> Could not size models for this hardware</CardTitle>
          <CardDescription>{String((error as any)?.message ?? "The recommendation service did not respond.")}</CardDescription>
        </CardHeader>
      </Card>
    );
  }

  const { hardware, best, bestNotInstalled } = data;
  const gpuLabel = hardware.gpus.length
    ? hardware.gpus.map((g) => `${g.name} (${g.vramGb} GB)`).join(", ")
    : "no GPU detected";
  const shown = showAll ? data.ranked : data.ranked.slice(0, 5);

  return (
    <Card data-testid="card-model-recommendation">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Sparkles className="h-5 w-5 text-primary" />
          Recommended local model for this hardware
        </CardTitle>
        <CardDescription className="space-y-1">
          <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="flex items-center gap-1"><Cpu className="h-3.5 w-3.5" /> {hardware.cpu ?? "unknown CPU"}{hardware.cores ? ` · ${hardware.cores} cores` : ""}</span>
            <span className="flex items-center gap-1"><HardDrive className="h-3.5 w-3.5" /> {hardware.ramGb} GB RAM</span>
            <span className="flex items-center gap-1"><Gauge className="h-3.5 w-3.5" /> {gpuLabel}</span>
            <span className="text-muted-foreground">~{hardware.bandwidthGBps} GB/s effective memory bandwidth</span>
          </span>
          {hardware.noUsableVram && (
            <span className="flex items-start gap-1" data-testid="text-no-usable-vram">
              <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>
                A graphics device is present but reports no VRAM ExSIEM can place a model in, so every
                model below is sized and timed against system RAM. That is the only path on this
                machine — it is not a penalty, and nothing here is scored down for it.
              </span>
            </span>
          )}
          {data.estimatesAreConservative && (
            <span className="flex items-start gap-1 text-amber-600 dark:text-amber-500" data-testid="text-conservative-warning">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>This device is not in the bandwidth table, so speed figures use a deliberately low assumption — real throughput is likely better than shown. {hardware.bandwidthBasis}</span>
            </span>
          )}
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4">
        {/* ── The answer ─────────────────────────────────────────────── */}
        {best ? (
          <div className="rounded-lg border border-primary/30 bg-primary/5 p-4" data-testid="block-best-model">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="text-lg font-semibold" data-testid="text-best-model-name">{best.displayName}</span>
                  <Badge variant="secondary" data-testid="badge-best-score">score {best.score}</Badge>
                  {/* "installed" is not "usable". A registered but DISABLED model is
                      invisible to routing, and this panel used to give it the same
                      green tick as a working one — on the same console that was
                      reporting no model enabled. */}
                  {!best.installed
                    ? <Badge variant="outline">not installed</Badge>
                    : best.enabled === false
                    ? <Badge variant="destructive" className="gap-1" data-testid="badge-best-disabled"><AlertTriangle className="h-3 w-3" /> installed but DISABLED</Badge>
                    : <Badge variant="outline" className="gap-1"><CheckCircle2 className="h-3 w-3" /> installed</Badge>}
                </div>
                <code className="text-xs text-muted-foreground">{best.tag}</code>
                <div className="flex flex-wrap gap-x-4 gap-y-1 pt-1 text-sm text-muted-foreground">
                  <span>~{best.tokensPerSec} tok/s est.</span>
                  <span>{fmtGb(best.needsGb)} needed</span>
                  <span>{fmtCtx(best.usableContext)} context{best.usableContext < best.nativeContext ? ` (of ${fmtCtx(best.nativeContext)} native)` : ""}</span>
                  <span>{best.placement === "gpu" ? "runs on GPU" : "runs on CPU"}</span>
                </div>
              </div>
              {!best.installed && (
                <Button onClick={() => setConfirmTag(best.tag)} disabled={!!jobId || install.isPending || !canInstall} title={installTitle} data-testid="button-install-best">
                  <Download className="mr-2 h-4 w-4" /> Download ({best.downloadGb} GB)
                </Button>
              )}
            </div>
            {best.installed && best.enabled === false && (
              <p className="mt-2 text-sm font-medium text-amber-600 dark:text-amber-500" data-testid="text-best-disabled-hint">
                This model is already on this host and registered — it is switched off, so nothing can route to it.
                Enable it in the model list below; it does not need to be downloaded again.
              </p>
            )}
            <ul className="mt-3 space-y-1 text-sm">
              {best.reasons.map((r, i) => <li key={i} className="text-muted-foreground">· {r}</li>)}
            </ul>
          </div>
        ) : (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/5 p-4" data-testid="block-nothing-fits">
            <p className="font-medium">No model in the catalog fits this hardware.</p>
            <p className="mt-1 text-sm text-muted-foreground">
              With {hardware.ramGb} GB of RAM and {gpuLabel}, even the smallest catalog model does not fit.
              Use a hosted API model instead, or add memory.
            </p>
          </div>
        )}

        {/* A better model exists but isn't the best OVERALL — offer it separately. */}
        {best?.installed && best.enabled !== false && bestNotInstalled && bestNotInstalled.tag !== best.tag && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border p-3" data-testid="block-best-not-installed">
            <div className="text-sm">
              <span className="font-medium">{bestNotInstalled.displayName}</span>
              <span className="text-muted-foreground"> · score {bestNotInstalled.score} · ~{bestNotInstalled.tokensPerSec} tok/s · not installed</span>
            </div>
            <Button variant="outline" size="sm" onClick={() => setConfirmTag(bestNotInstalled.tag)} disabled={!!jobId || install.isPending || !canInstall} title={installTitle} data-testid="button-install-alternate">
              <Download className="mr-2 h-4 w-4" /> Download ({bestNotInstalled.downloadGb} GB)
            </Button>
          </div>
        )}

        {/* ── Live pull ──────────────────────────────────────────────── */}
        {job && job.status !== "done" && (
          <div className="rounded-lg border p-3" data-testid="block-install-progress">
            <div className="flex items-center justify-between text-sm">
              <span className="font-medium" data-testid="text-install-state">
                {job.status === "failed" ? "Download failed"
                  : job.status === "downloaded" ? `${job.tag} is downloaded, but not registered`
                  : job.status === "registering" ? `Registering ${job.tag}`
                  : `Downloading ${job.tag}`}
              </span>
              {!isFinal(job.status) && <span className="text-muted-foreground">{job.percent !== null ? `${job.percent}%` : job.phase}</span>}
            </div>
            {!isFinal(job.status) && <Progress value={job.percent ?? 0} className="mt-2" data-testid="progress-install" />}
            <p className="mt-1 text-xs text-muted-foreground" data-testid="text-install-detail">
              {job.status === "failed" ? job.error
                : job.status === "downloaded" ? (job.registrationError ?? "It cannot be used until it is registered.")
                : job.phase}
            </p>
            {/* A finished job that is not "done" stays on screen until dismissed, and
                dismissing it is what lets another install start: it used to keep
                every Install button disabled until the page was reloaded. */}
            {isFinal(job.status) && (
              <div className="mt-2 flex gap-2">
                {job.status === "downloaded" && canInstall && (
                  <Button size="sm" onClick={() => registerAgain.mutate(job.id)} disabled={registerAgain.isPending} data-testid="button-register-again">
                    {registerAgain.isPending ? "Registering…" : "Register it"}
                  </Button>
                )}
                <Button variant="outline" size="sm" onClick={() => setJobId(null)} data-testid="button-dismiss-install">Dismiss</Button>
              </div>
            )}
          </div>
        )}

        {/* ── Ranked alternatives ────────────────────────────────────── */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-medium">Ranked for this hardware ({data.ranked.length} of {data.catalogSize} fit)</h4>
            <Button variant="ghost" size="sm" onClick={() => setShowAssumptions((v) => !v)} data-testid="button-toggle-assumptions">
              <Info className="mr-1 h-3.5 w-3.5" /> {showAssumptions ? "Hide" : "Show"} how these were calculated
            </Button>
          </div>
          {showAssumptions && best && (
            <div className="rounded border bg-muted/40 p-3 text-xs text-muted-foreground" data-testid="block-assumptions">
              {/* Name the SOURCE of the numbers. The panel sizes a model from the
                  catalog's published facts via server/aiModelFit — the same
                  estimator the model list uses for a registered row, but fed the
                  catalog's parameter count and quantisation rather than whatever
                  discovery could infer from the row's name, and at the largest
                  context that fits rather than the row's stored one. The two can
                  print different requirements for the same model; without this
                  line an operator has no way to tell which they are reading. */}
              <p className="mb-1 font-medium text-foreground">
                Nothing here was benchmarked. These size {best.tag} from the catalog's published parameter
                count and quantisation at a {fmtCtx(best.usableContext)} context — not from the copy
                registered on this host, whose own requirement is shown on its model card:
              </p>
              <ul className="space-y-0.5">{best.assumptions.map((a, i) => <li key={i}>· {a}</li>)}</ul>
            </div>
          )}
          <div className="divide-y rounded border">
            {shown.map((m) => (
              <div key={m.tag} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm" data-testid={`row-model-${m.tag}`}>
                <div className="min-w-0">
                  <span className="font-medium">{m.displayName}</span>
                  <span className="ml-2 text-xs text-muted-foreground">{m.paramsB}B · {m.quantization} · {fmtCtx(m.usableContext)}</span>
                </div>
                <div className="flex items-center gap-3 text-xs text-muted-foreground">
                  <span>{fmtGb(m.needsGb)}</span>
                  <span>~{m.tokensPerSec} tok/s</span>
                  <Badge variant={m.placement === "gpu" ? "secondary" : "outline"}>{m.score}</Badge>
                  {m.installed
                    ? (m.enabled === false
                        ? <AlertTriangle className="h-4 w-4 text-amber-500" aria-label="installed but disabled" data-testid={`icon-disabled-${m.tag}`} />
                        : <CheckCircle2 className="h-4 w-4 text-emerald-500" aria-label="installed" />)
                    : (
                      <Button variant="ghost" size="sm" onClick={() => setConfirmTag(m.tag)} disabled={!!jobId || install.isPending || !canInstall} title={installTitle} data-testid={`button-install-${m.tag}`}>
                        <Download className="h-3.5 w-3.5" />
                      </Button>
                    )}
                </div>
              </div>
            ))}
          </div>
          {data.ranked.length > 5 && (
            <Button variant="ghost" size="sm" onClick={() => setShowAll((v) => !v)} data-testid="button-toggle-all-models">
              {showAll ? "Show fewer" : `Show all ${data.ranked.length}`}
            </Button>
          )}
        </div>

        {/* Models that cannot run here, and why. Shown rather than hidden. */}
        {data.rejected.length > 0 && (
          <details className="text-sm" data-testid="block-rejected-models">
            <summary className="cursor-pointer text-muted-foreground">
              {data.rejected.length} model{data.rejected.length === 1 ? "" : "s"} will not run on this hardware
            </summary>
            <div className="mt-2 space-y-1">
              {data.rejected.map((m) => (
                <div key={m.tag} className="flex items-start gap-2 text-xs text-muted-foreground">
                  <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground/60" />
                  <span><span className="font-medium">{m.displayName}</span> — {m.reasons[0]}</span>
                </div>
              ))}
            </div>
          </details>
        )}
      </CardContent>

      {/* ── Confirm before spending gigabytes of someone's bandwidth ── */}
      <Dialog open={!!confirmTag} onOpenChange={(o) => !o && setConfirmTag(null)}>
        <DialogContent data-testid="dialog-confirm-install">
          <DialogHeader>
            <DialogTitle>Download {confirmTag}?</DialogTitle>
            <DialogDescription>
              {(() => {
                const m = data.ranked.concat(data.rejected).find((x) => x.tag === confirmTag);
                return m
                  ? `This pulls roughly ${m.downloadGb} GB from the Ollama registry onto this host and registers it for use. The download continues in the background; you can leave this page.`
                  : "This pulls the model onto this host and registers it for use.";
              })()}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setConfirmTag(null)} data-testid="button-cancel-install">Cancel</Button>
            <Button onClick={() => confirmTag && install.mutate(confirmTag)} disabled={install.isPending} data-testid="button-confirm-install">
              <Download className="mr-2 h-4 w-4" /> {install.isPending ? "Starting…" : "Download"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
