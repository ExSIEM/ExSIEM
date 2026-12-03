import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { apiRequest } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import {
  LifeBuoy,
  CheckCircle,
  XCircle,
  WifiOff,
  Copy,
  ExternalLink,
  Building2,
} from "lucide-react";
import { formatDate } from "@/lib/clock";
import { BRAND_SUPPORT_URL } from "@shared/brand";

interface SupportStatus {
  registered: boolean;
  installId: string | null;
  tier: "community" | "registered";
  registeredAt: string | null;
  offline: boolean;
  phoneHomeEnabled: boolean;
}

export default function SupportPage({ embedded = false }: { embedded?: boolean }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [companyName, setCompanyName] = useState("");

  const { data: status, isLoading, isError: statusError } = useQuery<SupportStatus>({
    queryKey: ["/api/support/status"],
  });

  const registerMutation = useMutation({
    mutationFn: () =>
      apiRequest("/api/support/register", "POST", { companyName }).then((r) => r.json()),
    onSuccess: (data: any) => {
      if (data.success) {
        toast({ title: "Registered!", description: "Your installation has been registered." });
        queryClient.invalidateQueries({ queryKey: ["/api/support/status"] });
      } else {
        toast({ title: "Notice", description: data.message, variant: "destructive" });
      }
    },
    onError: (e: any) => {
      toast({ title: "Error", description: e?.message || "Registration failed. Please try again.", variant: "destructive" });
    },
  });

  // Early return AFTER all hooks (Rules of Hooks): a return before useMutation
  // above changed the hook count once the status query errored → crash.
  if (statusError) return (
    <div className="p-6">
      <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
        Failed to load support status. Please refresh the page.
      </div>
    </div>
  );

  const shortId = status?.installId
    ? `EXSIEM-${status.installId.replace(/-/g, "").slice(0, 8).toUpperCase()}`
    : null;

  const copyId = async () => {
    if (!shortId) return;
    if (await copyText(shortId)) {
      toast({ title: "Copied", description: "Installation ID copied to clipboard." });
    } else {
      toast({ title: "Copy failed", description: "Could not access the clipboard. Copy the ID manually.", variant: "destructive" });
    }
  };

  return (
    <div>
    <EmbeddableHeader embedded={embedded} title="Support" icon={LifeBuoy} />
    <div className="container mx-auto max-w-3xl py-8 px-4 space-y-6">
      <div className="flex items-center gap-3">
        <LifeBuoy className="h-8 w-8 text-primary" />
        <div>
          {!embedded && (<h1 className="text-2xl font-bold">Support</h1>)}
          <p className="text-muted-foreground text-sm">
            Registration status and support resources for your ExSIEM installation.
          </p>
        </div>
      </div>

      {/* Installation ID */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Installation ID</CardTitle>
          <CardDescription>
            Reference this ID when opening a support ticket.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="h-9 w-48 bg-muted animate-pulse rounded" />
          ) : shortId ? (
            <div className="flex items-center gap-2">
              <code className="bg-muted px-3 py-1.5 rounded text-sm font-mono">{shortId}</code>
              <Button variant="ghost" size="icon" onClick={copyId} title="Copy">
                <Copy className="h-4 w-4" />
              </Button>
            </div>
          ) : (
            <span className="text-muted-foreground text-sm">Not available</span>
          )}
        </CardContent>
      </Card>

      {/* Registration status */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base flex items-center gap-2">
            Registration Status
            {!isLoading && (
              <Badge variant={status?.registered ? "default" : "secondary"}>
                {status?.registered ? "Registered" : "Community"}
              </Badge>
            )}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {isLoading ? (
            <div className="h-6 w-64 bg-muted animate-pulse rounded" />
          ) : status?.offline ? (
            <div className="flex items-start gap-3 rounded-lg border border-yellow-500/30 bg-yellow-500/10 p-4">
              <WifiOff className="h-5 w-5 text-yellow-500 mt-0.5 shrink-0" />
              <div className="space-y-1">
                <p className="text-sm font-medium">Offline mode enabled</p>
                <p className="text-sm text-muted-foreground">
                  Phone-home is disabled for this installation. To enable registration,
                  set <code className="bg-muted px-1 rounded">EXSIEM_REGISTRATION_URL</code> in{" "}
                  <code className="bg-muted px-1 rounded">.env</code> and remove{" "}
                  <code className="bg-muted px-1 rounded">EXSIEM_OFFLINE=true</code>.
                </p>
              </div>
            </div>
          ) : status?.registered ? (
            <div className="flex items-start gap-3 rounded-lg border border-green-500/30 bg-green-500/10 p-4">
              <CheckCircle className="h-5 w-5 text-green-500 mt-0.5 shrink-0" />
              <div className="space-y-1">
                <p className="text-sm font-medium">Installation registered</p>
                {status.registeredAt && !isNaN(new Date(status.registeredAt).getTime()) && (
                  <p className="text-sm text-muted-foreground">
                    Registered on {formatDate(status.registeredAt)}
                  </p>
                )}
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex items-start gap-3 rounded-lg border border-orange-500/30 bg-orange-500/10 p-4">
                <XCircle className="h-5 w-5 text-orange-500 mt-0.5 shrink-0" />
                <div className="space-y-1">
                  <p className="text-sm font-medium">Not registered</p>
                  <p className="text-sm text-muted-foreground">
                    {status?.phoneHomeEnabled
                      ? "Register to unlock support access and let us know about your deployment."
                      : "Configure EXSIEM_REGISTRATION_URL in .env to enable registration."}
                  </p>
                </div>
              </div>

              {status?.phoneHomeEnabled && (
                <div className="space-y-3">
                  <div className="space-y-1">
                    <Label htmlFor="company" className="flex items-center gap-1.5">
                      <Building2 className="h-3.5 w-3.5" />
                      Company / Organization (optional)
                    </Label>
                    <Input
                      id="company"
                      placeholder="Acme Corp"
                      value={companyName}
                      onChange={(e) => setCompanyName(e.target.value)}
                    />
                  </div>
                  <Button
                    onClick={() => registerMutation.mutate()}
                    disabled={registerMutation.isPending}
                  >
                    {registerMutation.isPending ? "Registering…" : "Register for Support"}
                  </Button>
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Support resources — on the support site. These were the source
          repository's issues and wiki, which were private during the beta: a
          404 for every tester who clicked them. A build with no support site
          shows no card rather than dead links. */}
      {BRAND_SUPPORT_URL ? (
        <Card data-testid="card-support-resources">
          <CardHeader>
            <CardTitle className="text-base">
              {status?.tier === "registered" ? "Registered Support" : "Community Support"}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <Button variant="outline" className="w-full justify-start gap-2" asChild>
              <a href={BRAND_SUPPORT_URL} target="_blank" rel="noreferrer" data-testid="link-support-report-issue">
                <ExternalLink className="h-4 w-4" />
                {status?.tier === "registered" ? "Open a Support Ticket" : "Report an Issue"}
              </a>
            </Button>
            <Button variant="outline" className="w-full justify-start gap-2" asChild>
              <a href={BRAND_SUPPORT_URL} target="_blank" rel="noreferrer" data-testid="link-support-docs">
                <ExternalLink className="h-4 w-4" />
                Documentation &amp; Setup Guide
              </a>
            </Button>
          </CardContent>
        </Card>
      ) : null}
    </div>
    </div>
  );
}
