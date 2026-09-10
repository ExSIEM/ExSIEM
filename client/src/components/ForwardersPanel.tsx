import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { useRole } from "@/hooks/useRole";
import { Copy, RefreshCw, Radio, Building2, Info } from "lucide-react";
import BindPlaneStatus from "@/components/BindPlaneStatus";
import type { Tenant } from "@shared/schema";
import { useExternalAddress } from "@/hooks/useExternalAddress";
import { ExternalAddressNotice } from "@/components/ExternalAddressNotice";

// Forwarder / agent ingest configuration. This lived on the Tenant Management
// page as free-text "agent ID" fields; it belongs here with the rest of the
// ingest surface. OpenTelemetry (OTLP) is the recommended transport —
// BindPlane and Fluent Bit uploads remain supported as legacy paths whose
// per-tenant agent IDs (UUID upload credentials, server-generated) are
// managed below.
export default function ForwardersPanel() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { isAdmin } = useRole();

  // Admins receive only their own tenant; superadmins all tenants.
  const { data: tenants = [], isLoading } = useQuery<Tenant[]>({
    queryKey: ["/api/tenants"],
    enabled: isAdmin,
  });

  const rotateMutation = useMutation({
    mutationFn: ({ tenantId, agent }: { tenantId: string; agent: "bindplane" | "fluentbit" }) =>
      apiJson(`/api/tenants/${tenantId}/rotate-agent-id`, "POST", { agent }),
    onSuccess: (_data, vars) => {
      queryClient.invalidateQueries({ queryKey: ["/api/tenants"] });
      toast({
        title: "Agent ID rotated",
        description: `New ${vars.agent === "bindplane" ? "BindPlane" : "Fluent Bit"} endpoint issued — the old endpoint stopped accepting uploads immediately.`,
      });
    },
    onError: (e: any) => toast({ title: "Rotation failed", description: e?.message || "Operation failed", variant: "destructive" }),
  });

  const copy = async (text: string, label: string) => {
    const ok = await copyText(text);
    toast(ok ? { title: `${label} copied` } : { title: "Copy failed", variant: "destructive" });
  };

  // NOT window.location.origin: these snippets are pasted into forwarders,
  // firewalls and Beats configs running on OTHER machines, where the
  // administrator's own browser address means that machine. See
  // client/src/hooks/useExternalAddress.ts.
  const address = useExternalAddress();
  const origin = address.origin || "https://your-exsiem-host";

  return (
    <div className="space-y-6">
      <ExternalAddressNotice address={address} />
      {/* ── OpenTelemetry — the recommended ingest path ── */}
      <Card className="border-cyan-500/40">
        <CardHeader>
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Radio className="h-5 w-5 text-cyan-500" />
                OpenTelemetry (OTLP)
                <Badge className="bg-cyan-100 text-cyan-800 dark:bg-cyan-900 dark:text-cyan-200">Recommended</Badge>
              </CardTitle>
              <CardDescription>
                Native OTLP/HTTP ingest for logs, metrics, and traces — JSON or protobuf, authenticated by API key.
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-2 sm:grid-cols-3">
            {[
              { label: "Logs", path: "/v1/logs" },
              { label: "Metrics", path: "/v1/metrics" },
              { label: "Traces", path: "/v1/traces" },
            ].map((ep) => (
              <div key={ep.path} className="flex items-center justify-between gap-2 border rounded-md px-3 py-2">
                <div className="min-w-0">
                  <p className="text-xs text-muted-foreground">{ep.label}</p>
                  <code className="text-xs break-all">POST {ep.path}</code>
                </div>
                <Button size="sm" variant="ghost" onClick={() => copy(`${origin}${ep.path}`, `${ep.label} endpoint`)} title={`Copy ${ep.label} endpoint URL`}>
                  <Copy className="h-3.5 w-3.5" />
                </Button>
              </div>
            ))}
          </div>
          <div>
            <p className="text-xs text-muted-foreground mb-1">OpenTelemetry Collector exporter configuration:</p>
            <code className="text-xs bg-muted p-2 rounded block whitespace-pre overflow-x-auto">
{`exporters:
  otlphttp:
    endpoint: ${origin}
    headers:
      X-API-Key: "<key from Settings → API Keys>"`}
            </code>
          </div>
          <p className="text-xs text-muted-foreground flex items-start gap-1">
            <Info className="h-3.5 w-3.5 mt-0.5 shrink-0" />
            The API key scopes ingested data to its tenant. OTLP/gRPC (:4317) is available when the server
            runs with ENABLE_OTLP_GRPC=true.
          </p>
        </CardContent>
      </Card>

      {/* ── Legacy forwarders: BindPlane / Fluent Bit ── */}
      {!isAdmin ? (
        <Alert>
          <AlertTitle>Admin role required</AlertTitle>
          <AlertDescription>
            BindPlane and Fluent Bit forwarder credentials are managed by tenant administrators.
          </AlertDescription>
        </Alert>
      ) : isLoading ? (
        <p className="text-sm text-muted-foreground">Loading forwarder configuration…</p>
      ) : (
        tenants.map((tenant) => (
          <Card key={tenant.id}>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <Building2 className="h-4 w-4" />
                {tenant.name}
                <Badge variant="outline" className="text-xs">Legacy forwarders</Badge>
              </CardTitle>
              <CardDescription>
                Per-tenant upload credentials for BindPlane and Fluent Bit. Agent IDs are server-generated
                UUIDs — the ingest endpoints reject any other format. Prefer OTLP above for new sources.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {([
                { agent: "bindplane" as const, label: "BindPlane", id: tenant.bindplaneAgentId, pathPrefix: "/api/bindplane/logs/" },
                { agent: "fluentbit" as const, label: "Fluent Bit", id: tenant.fluentbitAgentId, pathPrefix: "/api/fluentbit/logs/" },
              ]).map(({ agent, label, id, pathPrefix }) => (
                <div key={agent} className="border rounded-md p-3 space-y-2">
                  <div className="flex items-center justify-between">
                    <p className="text-sm font-medium">{label}</p>
                    <div className="flex items-center gap-2">
                      {id && (
                        <Button size="sm" variant="ghost" onClick={() => copy(`${origin}${pathPrefix}${id}`, `${label} endpoint`)} title={`Copy ${label} endpoint URL`}>
                          <Copy className="h-3.5 w-3.5 mr-1" /> Copy URL
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={rotateMutation.isPending}
                        onClick={() => rotateMutation.mutate({ tenantId: tenant.id, agent })}
                        title={id ? `Rotate the ${label} agent ID — invalidates the current endpoint immediately` : `Generate a ${label} agent ID`}
                      >
                        <RefreshCw className="h-3.5 w-3.5 mr-1" />
                        {id ? "Rotate" : "Generate"}
                      </Button>
                    </div>
                  </div>
                  {id ? (
                    <>
                      <div className="text-xs">
                        <span className="text-muted-foreground">Agent ID: </span>
                        <code className="font-mono">{id}</code>
                      </div>
                      <code className="text-xs bg-muted p-2 rounded block break-all">POST {pathPrefix}{id}</code>
                      {agent === "fluentbit" && (
                        <code className="text-xs bg-muted p-2 rounded block whitespace-pre overflow-x-auto">
{`[OUTPUT]
    Name   http
    Match  *
    Host   ${(() => { try { return new URL(origin).hostname; } catch { return "your-exsiem-host"; } })()}
    Port   443
    URI    ${pathPrefix}${id}
    Format json
    tls    on`}
                        </code>
                      )}
                    </>
                  ) : (
                    <p className="text-xs text-muted-foreground">
                      No agent ID issued yet — generate one to receive a working upload endpoint.
                    </p>
                  )}
                </div>
              ))}
              <BindPlaneStatus tenant={tenant} />
            </CardContent>
          </Card>
        ))
      )}
    </div>
  );
}
