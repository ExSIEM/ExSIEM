/**
 * The case's investigation hub.
 *
 * Measured before this existed: the case page asked the server for exactly four
 * things — the case, dashboard stats, the playbook list and assignable users. It
 * never fetched the offense that CREATED the case, its artifacts, any enrichment
 * or any context, even though the server already serves all of them
 * (/api/offenses/:id, /api/offense-artifacts?offenseId=, /api/ioc/enrich/:indicator,
 * /api/soar/execute). The linked offense appeared in the activity timeline as
 * PLAIN TEXT, so reaching the evidence behind a case meant leaving the page,
 * navigating to Security Offenses, retyping a 40-character title and hunting for
 * the row — for the single most common action in triage.
 *
 * The sidebar's "Linked Offense" card already owns the offense itself (and adds
 * magnitude, event count and the AI narrative), so this panel deliberately does
 * NOT restate it. What was genuinely missing — and is what an analyst needs to
 * DECIDE — is what the offense touched, whether those indicators are known-bad,
 * and the containment action: each one click, without leaving the case.
 */
import { useState } from "react";
import { useLocation } from "wouter";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { useToast } from "@/hooks/use-toast";
import { copyText } from "@/lib/copyText";
import { apiJson } from "@/lib/queryClient";
import { logSearchHref } from "@/lib/observables";
import {
  Loader2, Ban, ServerCrash, UserX,
  Sparkles, CircleAlert, CircleCheck, Fingerprint, Copy, Search,
} from "lucide-react";

interface Artifact {
  id: string;
  artifactType: string;
  value: string;
  description?: string | null;
  source?: string;
  confidence?: number | null;
  isMalicious?: boolean | null;
  threatIntelMatch?: boolean | null;
}

interface Enrichment {
  indicator: string;
  type?: string | null;
  malicious?: boolean;
  confidence?: number;
  sources?: string[];
  tags?: string[];
  cachedAt?: string | null;
  pending?: boolean;
}

const ARTIFACT_LABEL: Record<string, string> = {
  ip_address: "IP", domain: "Domain", url: "URL", file_hash: "Hash", email: "Email",
  user_account: "User", process: "Process", registry_key: "Registry",
  certificate: "Cert", malware_sample: "Sample",
};

/**
 * Which containment verbs a given artifact type can actually be acted on with.
 *
 * Deliberately conservative: only the three verbs `POST /api/soar/execute`
 * dispatches through the real containment path (block_ip / isolate_host /
 * disable_user) are offered, and only for the artifact types they can target. A
 * "Block" button beside a file hash would be a button that cannot work, and this
 * product's containment path already refuses to report an action it did not
 * take — the UI should not undo that by offering one.
 */
function containmentFor(artifactType: string): Array<{ action: string; label: string; Icon: any }> {
  switch (artifactType) {
    case "ip_address":
      return [
        { action: "block_ip", label: "Block IP", Icon: Ban },
        { action: "isolate_host", label: "Isolate", Icon: ServerCrash },
      ];
    case "user_account":
      return [{ action: "disable_user", label: "Disable user", Icon: UserX }];
    default:
      return [];
  }
}

export function CaseInvestigationPanel({
  caseId, offenseId, tenantSeverity,
}: { caseId: string; offenseId?: string | null; tenantSeverity?: string }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [, setLocation] = useLocation();
  const [enriched, setEnriched] = useState<Record<string, Enrichment>>({});
  const [busy, setBusy] = useState<string | null>(null);

  const { data: artifacts = [], isLoading: artifactsLoading } = useQuery<Artifact[]>({
    queryKey: [`/api/offense-artifacts?offenseId=${offenseId}`],
    enabled: !!offenseId,
  });

  const enrichMutation = useMutation({
    mutationFn: async (value: string) =>
      apiJson<Enrichment>(`/api/ioc/enrich/${encodeURIComponent(value)}`),
    onSuccess: (data, value) => {
      setEnriched((prev) => ({ ...prev, [value]: data }));
      if (data?.pending) {
        toast({
          title: "Enrichment requested",
          description: "No cached verdict yet — the lookup was queued. Click Enrich again in a moment.",
        });
      }
    },
    onError: (e: any) => toast({ title: "Enrichment failed", description: String(e?.message ?? e), variant: "destructive" }),
  });

  const containMutation = useMutation({
    mutationFn: async ({ action, target }: { action: string; target: string }) =>
      // caseId: the route writes the outcome onto the case's timeline (its
      // "To containment" tile and Activity Timeline said nothing ran before).
      apiJson<any>("/api/soar/execute", "POST", { actionType: action, target, offenseId, caseId }),
    onSuccess: (res: any) => {
      // The route reports honestly when nothing could enforce the action; surface
      // that as a FAILURE toast rather than a green tick, matching the server.
      // It answers { id, status, result, completedAt } — `result` is the text.
      const ok = res?.status === "success";
      toast({
        title: ok ? "Containment carried out" : "Not contained",
        description: res?.result || res?.message || (ok ? "Done" : "No effector could carry this out."),
        variant: ok ? undefined : "destructive",
      });
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
    },
    // A 502 ("recorded but did NOT take effect") arrives here, not in onSuccess:
    // the row is on the case's timeline either way, so refresh it.
    onError: (e: any) => {
      toast({ title: "Not contained", description: String(e?.message ?? e), variant: "destructive" });
      void queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
    },
  });

  const copy = (v: string) => {
    // `navigator.clipboard?.writeText(v).then(…)` threw on a plain-HTTP
    // origin: the optional chain yields undefined there, and `.then` on
    // undefined is a TypeError inside the click handler. copyText never
    // throws and says whether the copy happened.
    void copyText(v).then((copied) => toast(copied
      ? { title: "Copied", description: v.slice(0, 60) }
      : { title: "Copy failed", description: "Clipboard unavailable on this origin — copy the value manually.", variant: "destructive" }));
  };

  return (
    <Card data-testid="case-investigation-panel">
      <CardHeader className="pb-3">
        <CardTitle className="flex items-center gap-2 text-base">
          <Fingerprint className="h-4 w-4" />
          Artifacts &amp; Enrichment
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">

        {/* ── What it touched, and what to do about it ─────────────────────── */}
        {offenseId && (
          <div>
            <div className="mb-2 flex items-center justify-between">
              <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                <Fingerprint className="h-3.5 w-3.5" />
                Artifacts
                {artifacts.length > 0 && (
                  <span className="ml-1 rounded bg-muted px-1.5 py-0.5 text-[10px] tabular-nums">{artifacts.length}</span>
                )}
              </h4>
            </div>

            {artifactsLoading ? (
              <div className="flex items-center gap-2 text-sm text-muted-foreground">
                <Loader2 className="h-3.5 w-3.5 animate-spin" /> Loading artifacts…
              </div>
            ) : artifacts.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No artifacts recorded against this offense yet.
              </p>
            ) : (
              <div className="space-y-1.5" data-testid="artifact-list">
                {artifacts.map((a) => {
                  const enr = enriched[a.value];
                  const actions = containmentFor(a.artifactType);
                  return (
                    <div
                      key={a.id}
                      data-testid="artifact-row"
                      className="flex flex-wrap items-center gap-2 rounded-md border border-border bg-card px-2.5 py-2"
                    >
                      <Badge variant="outline" className="shrink-0 text-[10px]">
                        {ARTIFACT_LABEL[a.artifactType] ?? a.artifactType}
                      </Badge>
                      <code className="min-w-0 flex-1 truncate font-mono text-xs" title={a.value}>{a.value}</code>

                      {a.isMalicious && (
                        <span className="inline-flex shrink-0 items-center gap-1 rounded border border-red-500/30 bg-red-500/10 px-1.5 text-[10px] font-medium text-red-600 dark:text-red-400">
                          <CircleAlert className="h-2.5 w-2.5" /> malicious
                        </span>
                      )}

                      {/* Enrichment verdict, once fetched — stated as what it is,
                          including the honest "queued, nothing cached yet". */}
                      {enr && (
                        <span
                          data-testid="artifact-enrichment"
                          className={`inline-flex shrink-0 items-center gap-1 rounded px-1.5 text-[10px] font-medium ${
                            enr.pending ? "bg-muted text-muted-foreground"
                              : enr.malicious ? "bg-red-500/10 text-red-600 dark:text-red-400"
                              : "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                          }`}
                          title={enr.sources?.length ? `Sources: ${enr.sources.join(", ")}` : undefined}
                        >
                          {enr.pending ? "lookup queued"
                            : enr.malicious
                              ? <><CircleAlert className="h-2.5 w-2.5" /> known bad{typeof enr.confidence === "number" ? ` (${enr.confidence})` : ""}</>
                              : <><CircleCheck className="h-2.5 w-2.5" /> no intel match</>}
                        </span>
                      )}

                      <div className="ml-auto flex shrink-0 items-center gap-1">
                        {/* The question every artifact raises — what else did this
                            do? — used to be a copy, a page change and a paste. The
                            search carries the case, so a hit attaches back to it. */}
                        <Button
                          size="sm" variant="ghost" className="h-7 px-2 text-xs"
                          data-testid="artifact-search"
                          onClick={() => setLocation(logSearchHref(a.value, caseId))}
                          title="Search the logs for this value (results can be attached to this case)"
                        >
                          <Search className="h-3.5 w-3.5" />
                          <span className="ml-1">Search logs</span>
                        </Button>
                        <Button
                          size="sm" variant="ghost" className="h-7 px-2 text-xs"
                          data-testid="artifact-enrich"
                          disabled={enrichMutation.isPending}
                          onClick={() => enrichMutation.mutate(a.value)}
                          title="Look this indicator up in threat intelligence"
                        >
                          {enrichMutation.isPending && enrichMutation.variables === a.value
                            ? <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            : <Sparkles className="h-3.5 w-3.5" />}
                          <span className="ml-1">Enrich</span>
                        </Button>

                        {actions.map(({ action, label, Icon }) => (
                          <Button
                            key={action}
                            size="sm" variant="ghost"
                            className="h-7 px-2 text-xs text-red-600 hover:bg-red-500/10 hover:text-red-600 dark:text-red-400"
                            data-testid={`artifact-contain-${action}`}
                            disabled={containMutation.isPending}
                            onClick={() => {
                              if (!confirm(`${label}: ${a.value}\n\nThis dispatches a real containment action. Continue?`)) return;
                              setBusy(a.id);
                              containMutation.mutate({ action, target: a.value }, { onSettled: () => setBusy(null) });
                            }}
                            title={`${label} — dispatched through the real containment path`}
                          >
                            {containMutation.isPending && busy === a.id
                              ? <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              : <Icon className="h-3.5 w-3.5" />}
                            <span className="ml-1">{label}</span>
                          </Button>
                        ))}

                        <Button
                          size="sm" variant="ghost" className="h-7 w-7 p-0"
                          onClick={() => copy(a.value)}
                          aria-label={`Copy ${a.value}`}
                          title="Copy value"
                        >
                          <Copy className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
