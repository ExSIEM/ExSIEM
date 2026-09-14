/**
 * "How do I send logs here?" — per-transport activation instructions built
 * from where THIS install actually listens (GET /api/log-sources/listeners),
 * never from a hand-typed example. ADM-02 (docs/FIRST_RUN_BACKLOG.md): the
 * Log Sources page listed supported types but never told a new administrator
 * which port to point a firewall at.
 */
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Copy, Check, Cable } from "lucide-react";
import { copyText } from "@/lib/copyText";

interface Listeners {
  host: string | null;
  baseUrl: string | null;
  syslog: { enabled: boolean; udp: number; tcp: number; tls: number | null };
  otlp: { http: string | null; grpc: number };
  hec: { url: string | null; note: string };
  beats: { enabled: boolean; port: number };
  netflow: { port: number };
  agent: { installUrl: string | null; page: string };
}

function Snippet({ label, code, note }: { label: string; code: string; note?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-muted-foreground">{label}</span>
        <Button size="sm" variant="ghost" className="h-6 px-2" onClick={async () => { await copyText(code); setCopied(true); setTimeout(() => setCopied(false), 1500); }} title="Copy">
          {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
        </Button>
      </div>
      <pre className="text-xs bg-muted rounded p-2 overflow-x-auto whitespace-pre-wrap break-all" data-testid="activation-snippet">{code}</pre>
      {note && <p className="text-[11px] text-muted-foreground">{note}</p>}
    </div>
  );
}

export function SourceActivationGuide({ open, onOpenChange, initialTab = "syslog" }: { open: boolean; onOpenChange: (o: boolean) => void; initialTab?: string }) {
  const { data, isLoading, isError } = useQuery<Listeners>({ queryKey: ["/api/log-sources/listeners"], enabled: open, staleTime: 60_000 });
  const host = data?.host ?? "<this-host>";
  const base = data?.baseUrl ?? "https://<this-host>";
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto" data-testid="dialog-activation-guide">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2"><Cable className="h-5 w-5" /> How to send logs to this install</DialogTitle>
        </DialogHeader>
        {isLoading ? (
          <p className="text-sm text-muted-foreground">Resolving where this server listens…</p>
        ) : isError || !data ? (
          <p className="text-sm text-muted-foreground">Could not resolve listener addresses. The ports below are the defaults; check docs/CONFIGURATION.md.</p>
        ) : null}
        <p className="text-sm text-muted-foreground">
          Addresses below are read from this server's running configuration
          {data?.host ? <> — it is reachable as <code className="text-foreground">{data.host}</code></> : null}.
          A source registers itself on its first event; until then its row reads <em>waiting for first event</em>.
        </p>
        <Tabs defaultValue={initialTab}>
          <TabsList className="flex-wrap h-auto">
            <TabsTrigger value="syslog">Syslog</TabsTrigger>
            <TabsTrigger value="agent">Endpoint agent</TabsTrigger>
            <TabsTrigger value="otlp">OTLP</TabsTrigger>
            <TabsTrigger value="hec">Splunk HEC</TabsTrigger>
            <TabsTrigger value="beats">Beats</TabsTrigger>
            <TabsTrigger value="netflow">NetFlow</TabsTrigger>
          </TabsList>
          <TabsContent value="syslog" className="space-y-3">
            {data && !data.syslog.enabled && <p className="text-xs text-amber-700 dark:text-amber-300">Syslog is disabled on this server (SYSLOG_ENABLED=false).</p>}
            <Snippet label={`rsyslog (UDP ${data?.syslog.udp ?? 5514})`} code={`*.* @${host}:${data?.syslog.udp ?? 5514}`} note="Append to /etc/rsyslog.d/50-exsiem.conf, then: systemctl restart rsyslog" />
            <Snippet label={`rsyslog (TCP ${data?.syslog.tcp ?? 5514}, reliable)`} code={`*.* @@${host}:${data?.syslog.tcp ?? 5514}`} />
            {data?.syslog.tls && <Snippet label={`rsyslog over TLS ${data.syslog.tls}`} code={`*.* @@${host}:${data.syslog.tls}`} note="Requires the TLS driver (imtcp/omfwd with gtls) and your CA." />}
            <Snippet label="syslog-ng" code={`destination d_exsiem { network("${host}" port(${data?.syslog.tcp ?? 5514}) transport("tcp")); };\nlog { source(s_src); destination(d_exsiem); };`} />
            <Snippet label="Firewall / appliance" code={`Syslog server: ${host}   Port: ${data?.syslog.udp ?? 5514}   Protocol: UDP (or TCP ${data?.syslog.tcp ?? 5514})   Format: RFC 5424 or CEF`} note="Senders from private networks are accepted automatically; public senders need SYSLOG_TRUSTED_NETWORKS or a Log Source with their address." />
            <Snippet label="Prove the transport from any Linux host" code={`logger -n ${host} -P ${data?.syslog.udp ?? 5514} -d "exsiem activation test from $(hostname)"`} note="A test line proves the path to the port, not the source's own logging — the source row turns green on its first real event." />
          </TabsContent>
          <TabsContent value="agent" className="space-y-3">
            <p className="text-sm">The endpoint agent (Windows, Linux, macOS, AIX) is installed from the <a href={data?.agent.page ?? "/agents"} className="underline">Agents</a> page, which generates a one-line installer carrying this server's address and an enrollment token.</p>
            {data?.agent.installUrl && <Snippet label="Installer endpoint this install serves" code={data.agent.installUrl} />}
          </TabsContent>
          <TabsContent value="otlp" className="space-y-3">
            <Snippet label="OTLP/HTTP (logs)" code={`OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=${data?.otlp.http ?? `${base}/v1/logs`}`} note={'Authenticate with a log source token: OTEL_EXPORTER_OTLP_HEADERS="authorization=Bearer <token>"'} />
            <Snippet label={`OTLP/gRPC (port ${data?.otlp.grpc ?? 4317})`} code={`OTEL_EXPORTER_OTLP_ENDPOINT=http://${host}:${data?.otlp.grpc ?? 4317}`} />
          </TabsContent>
          <TabsContent value="hec" className="space-y-3">
            <Snippet label="Splunk HEC-compatible endpoint" code={data?.hec.url ?? `${base}/services/collector/event`} note={data?.hec.note} />
            <Snippet label="Prove it with curl" code={`curl -sk ${data?.hec.url ?? `${base}/services/collector/event`} -H "Authorization: Splunk <token>" -d '{"event":"exsiem activation test","sourcetype":"manual"}'`} />
          </TabsContent>
          <TabsContent value="beats" className="space-y-3">
            {data && !data.beats.enabled && <p className="text-xs text-amber-700 dark:text-amber-300">The Beats/Lumberjack receiver is off (BEATS_ENABLED). Enable it in the server configuration first.</p>}
            <Snippet label={`Filebeat / Winlogbeat output (port ${data?.beats.port ?? 5044})`} code={`output.logstash:\n  hosts: ["${host}:${data?.beats.port ?? 5044}"]`} />
          </TabsContent>
          <TabsContent value="netflow" className="space-y-3">
            <Snippet label={`NetFlow v5/v9 / IPFIX exporter target (UDP ${data?.netflow.port ?? 2055})`} code={`Collector: ${host}   Port: ${data?.netflow.port ?? 2055}   Protocol: UDP`} />
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
}
