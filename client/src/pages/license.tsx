import { useState, useEffect } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { apiRequest } from "@/lib/queryClient";
import { KeyRound, ShieldCheck, ShieldOff, ExternalLink, Clock } from "lucide-react";
import { formatDateTime } from "@/lib/clock";
import { BRAND_SUPPORT_URL } from "@shared/brand";

interface SupportStatus {
  edition?: string;
  active?: boolean;
  valid?: boolean;
  type?: string;
  company?: string;
  expiresAt?: string | null;
  source?: "env" | "db";
}

/** "3d 4h" / "6h 12m" / "less than a minute" — a grant is at most 7 days. */
function remaining(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const ms = new Date(iso).getTime() - Date.now();
  if (!Number.isFinite(ms) || ms <= 0) return null;
  const mins = Math.floor(ms / 60000);
  if (mins < 1) return "less than a minute";
  const d = Math.floor(mins / 1440), h = Math.floor((mins % 1440) / 60), m = mins % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function LicensePage({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no shared page header, so there is nothing to leave out
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [key, setKey] = useState("");

  // The page's primary job is no longer activation — it is answering "does
  // anyone have support access to this deployment right now, and until when".
  const { data: status } = useQuery<SupportStatus>({
    queryKey: ["/api/license/status"],
    // A support grant is time-boxed (7 days max). Without a poll, an expired grant
    // kept rendering as "active" for as long as the tab stayed open.
    refetchInterval: 60_000,
    refetchOnWindowFocus: true,
  });

  // Re-evaluate locally each minute too, so the countdown ticks down and a grant
  // that lapses between polls stops showing as active immediately.
  const [, setClockTick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setClockTick((n) => n + 1), 60_000);
    return () => clearInterval(t);
  }, []);

  const expiresAt = status?.expiresAt ? new Date(status.expiresAt).getTime() : null;
  const expired = expiresAt !== null && Number.isFinite(expiresAt) && expiresAt <= Date.now();
  const isActive = Boolean(status?.active ?? status?.valid) && !expired;
  const left = remaining(status?.expiresAt);
  const fromEnv = status?.source === "env";

  const activateMutation = useMutation({
    mutationFn: () =>
      apiRequest("/api/license/activate", "POST", { key }).then((r) => r.json()),
    onSuccess: async (data: any) => {
      if (data.valid) {
        // NOT "fully unlocked" — a support grant unlocks nothing, because
        // nothing is gated. Saying otherwise is the claim this page exists to
        // stop making. Staying put also matters: an operator recording a grant
        // is not starting a new install, so no redirect into onboarding.
        toast({
          title: "Support access granted",
          description: data.expiresAt
            ? `Recorded in the audit log. It ends automatically on ${formatDateTime(data.expiresAt)}.`
            : "Recorded in the audit log.",
        });
        setKey("");
        queryClient.invalidateQueries({ queryKey: ["/api/license/status"] });
      } else {
        toast({
          title: "Key not accepted",
          description: data.message || "The support key was invalid or has expired.",
          variant: "destructive",
        });
      }
    },
    onError: (err: any) => {
      toast({
        title: "Activation failed",
        description: err?.message || "Could not record the support access key.",
        variant: "destructive",
      });
    },
  });

  const revokeMutation = useMutation({
    mutationFn: () => apiRequest("/api/license/activate", "DELETE").then((r) => r.json()),
    onSuccess: (data: any) => {
      toast({
        title: data.removed ? "Support access ended" : "Nothing to end",
        description: data.envKeyStillSet
          ? "A key is also set via EXSIEM_LICENSE_KEY in the environment — remove it there and restart to fully withdraw access."
          : data.removed
            ? "The stored key was removed and the revocation recorded in the audit log."
            : "There was no stored support key.",
        variant: data.envKeyStillSet ? "destructive" : undefined,
      });
      queryClient.invalidateQueries({ queryKey: ["/api/license/status"] });
    },
    onError: (err: any) => {
      toast({
        title: "Could not end support access",
        description: err?.message || "The stored key was not removed.",
        variant: "destructive",
      });
    },
  });

  return (
    <div className="min-h-screen bg-background flex items-center justify-center p-4">
      <div className="w-full max-w-md space-y-6">
        {/* Header */}
        <div className="text-center space-y-2">
          <div className="flex justify-center">
            <div className="rounded-full bg-primary/10 p-4">
              <KeyRound className="h-8 w-8 text-primary" />
            </div>
          </div>
          <h1 className="text-2xl font-bold">Support Access</h1>
          <p className="text-muted-foreground text-sm">
            ExSIEM is free and open source (AGPLv3) and is <strong>fully
            functional without any key</strong>. Nothing on this page is
            required — it exists only if you want to grant temporary support
            access to your install.
          </p>
        </div>

        {/* Current state — the question an operator actually comes here to ask */}
        <Card data-testid="support-access-status">
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              {isActive
                ? <ShieldCheck className="h-4 w-4 text-amber-500" />
                : <ShieldOff className="h-4 w-4 text-muted-foreground" />}
              {isActive ? "Support access is active" : "No support access is active"}
            </CardTitle>
            <CardDescription>
              {isActive ? (
                <>
                  {status?.company ? <>Granted for <strong>{status.company}</strong>. </> : null}
                  {left
                    ? <>It ends automatically in <strong>{left}</strong>
                        {status?.expiresAt ? <> ({formatDateTime(status.expiresAt)})</> : null}.</>
                    : <>It has no recorded expiry.</>}
                  {fromEnv ? <> This key comes from <code>EXSIEM_LICENSE_KEY</code> in the environment, so it must be removed there and the service restarted.</> : null}
                </>
              ) : (
                <>Nobody currently holds a support-access grant for this deployment.</>
              )}
            </CardDescription>
          </CardHeader>
          {isActive && !fromEnv ? (
            <CardContent>
              <Button
                variant="destructive"
                className="w-full"
                onClick={() => revokeMutation.mutate()}
                disabled={revokeMutation.isPending}
                data-testid="button-revoke-support-access"
              >
                {revokeMutation.isPending ? "Ending…" : "End support access now"}
              </Button>
            </CardContent>
          ) : null}
        </Card>

        {/* Key entry */}
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <Clock className="h-4 w-4" />
              Support access key (optional)
            </CardTitle>
            <CardDescription>
              If you have asked for help, you may be given a short-lived key that
              records your consent for support access. It always expires, and it
              unlocks no features — there are none to unlock. You can ignore this
              page entirely.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="license-key">Support access key</Label>
              <Input
                id="license-key"
                placeholder="EXS2-…"
                value={key}
                onChange={(e) => setKey(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && key.trim()) activateMutation.mutate();
                }}
                className="font-mono"
              />
            </div>
            <Button
              className="w-full"
              onClick={() => activateMutation.mutate()}
              disabled={!key.trim() || activateMutation.isPending}
            >
              {activateMutation.isPending ? "Activating…" : "Activate support access"}
            </Button>
          </CardContent>
        </Card>

        {/* Help link — to the support site, never the source repository: that
            was private during the beta, so its wiki was a 404 for every tester.
            A build with no support site shows no link rather than a dead one. */}
        {BRAND_SUPPORT_URL ? (
          <div className="text-center text-sm text-muted-foreground">
            <a
              href={BRAND_SUPPORT_URL}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 underline underline-offset-2"
              data-testid="link-support-docs"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              Documentation &amp; setup guide
            </a>
          </div>
        ) : null}
      </div>
    </div>
  );
}
