/**
 * Getting logs in, and knowing they got in.
 *
 *   SourceStatusCard — "Is it working?" One line per source the server has
 *                      heard from: working, not recognised, all dropped or gone
 *                      quiet — and the screen that fixes it. An administrator
 *                      used to assemble that from Parse Health, Stored & Dropped
 *                      and Log Search.
 *   AddSourceGuide   — pick what you are sending, copy the exact command for
 *                      THIS server (addresses come from its running
 *                      configuration, GET /api/log-sources/listeners), and
 *                      watch for the first event to arrive without leaving the
 *                      page. Then, or instead, paste one line and see what
 *                      ExSIEM makes of it.
 *
 * Nothing here is typed by hand or estimated: the commands name the ports this
 * install listens on, and the arrival list is what the gate has counted.
 */
import { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Textarea } from "@/components/ui/textarea";
import { apiJson } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { formatNumber } from "@/lib/clock";
import { timeAgo } from "@/lib/safeDate";
import { Check, CheckCircle2, CircleAlert, CircleDashed, Copy, Loader2 } from "lucide-react";

export interface SourceStatus {
  source: string; lastSeen: string; received: number; stored: number; dropped: number;
  parser: string | null; recognisedPct: number | null;
  verdict: "working" | "not_recognised" | "all_dropped" | "quiet";
  summary: string; fix: { label: string; href: string } | null;
}
interface StatusResponse { sources: SourceStatus[]; windowHours: number }
interface Listeners {
  host: string | null; baseUrl: string | null;
  syslog: { enabled: boolean; udp: number; tcp: number };
  otlp: { http: string | null; grpc: number };
  hec: { url: string | null; note: string };
  beats: { enabled: boolean; port: number };
  netflow: { port: number };
  agent: { installUrl: string | null; page: string };
}
interface TryLineResult {
  parser: string; recognised: boolean; level: string; category: string; message: string;
  fields: { name: string; value: string }[]; ruleInterest: "none" | "candidate" | "match"; summary: string;
}

const VERDICT_LABEL: Record<SourceStatus["verdict"], string> = { working: "Working", not_recognised: "Not recognised", all_dropped: "All dropped", quiet: "Gone quiet" };
function VerdictIcon({ v }: { v: SourceStatus["verdict"] }) {
  if (v === "working") return <CheckCircle2 className="h-4 w-4 shrink-0 text-green-600" aria-hidden />;
  if (v === "quiet") return <CircleDashed className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />;
  return <CircleAlert className="h-4 w-4 shrink-0 text-amber-600" aria-hidden />;
}

function StatusRow({ s }: { s: SourceStatus }) {
  return (
    <li className="py-3" data-testid={`row-source-status-${s.source}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <VerdictIcon v={s.verdict} />
            <span className="font-mono break-all">{s.source}</span>
            <span className="text-xs text-muted-foreground" data-testid={`text-source-verdict-${s.source}`}>{VERDICT_LABEL[s.verdict]} · last event {timeAgo(s.lastSeen)}</span>
          </div>
          <p className="text-sm text-muted-foreground break-words">{s.summary}</p>
        </div>
        {s.fix && <Link href={s.fix.href}><Button variant="outline" className="min-h-11 shrink-0" data-testid={`button-source-fix-${s.source}`}>{s.fix.label}</Button></Link>}
      </div>
    </li>
  );
}

/** "Is it working?" — worst first, so what needs a person is at the top. */
export function SourceStatusCard() {
  const { data, isLoading, isError } = useQuery<StatusResponse>({ queryKey: ["/api/log-sources/status"], refetchInterval: 30_000 });
  const problems = data?.sources.filter((s) => s.verdict !== "working").length ?? 0;
  return (
    <Card data-testid="card-source-status">
      <CardHeader>
        <CardTitle className="text-base">Is it working?</CardTitle>
        <CardDescription>
          Every source this server has heard from in the last {data?.windowHours ?? 24} hours, judged from what it counted — the ones that need you first.
        </CardDescription>
      </CardHeader>
      <CardContent className="text-sm">
        {isLoading ? <p className="text-muted-foreground">Loading…</p> : isError || !data ? (
          <p className="text-muted-foreground" data-testid="text-source-status-unavailable">The source status could not be loaded.</p>
        ) : data.sources.length === 0 ? (
          <p className="text-muted-foreground" data-testid="text-no-source-status">
            No source has sent anything to this server in the last {data.windowHours} hours. <Link href="/log-sources?tab=add" className="text-primary hover:underline">Add a source</Link> to send the first one.
          </p>
        ) : (
          <>
            <p className="text-xs text-muted-foreground" data-testid="text-source-status-count">
              {formatNumber(data.sources.length)} source{data.sources.length === 1 ? "" : "s"} · {problems === 0 ? "all working" : `${formatNumber(problems)} need${problems === 1 ? "s" : ""} attention`}
            </p>
            <ul className="divide-y" data-testid="list-source-status">{data.sources.slice(0, 50).map((s) => <StatusRow key={s.source} s={s} />)}</ul>
            {data.sources.length > 50 && <p className="pt-2 text-xs text-muted-foreground">Showing the first 50 of {formatNumber(data.sources.length)}, worst first.</p>}
          </>
        )}
      </CardContent>
    </Card>
  );
}

function Snippet({ label, code, note }: { label: string; code: string; note?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted-foreground">{label}</span>
        <Button size="sm" variant="ghost" className="min-h-9 px-2" aria-label={`Copy: ${label}`} onClick={() => { void copyText(code).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500); }); }}>
          {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
        </Button>
      </div>
      <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded bg-muted p-2 text-xs" data-testid="add-source-snippet">{code}</pre>
      {note && <p className="text-[11px] text-muted-foreground">{note}</p>}
    </div>
  );
}

type Kind = "linux" | "windows" | "network" | "app" | "collector" | "netflow";
const KINDS: { id: Kind; label: string; hint: string }[] = [
  { id: "linux", label: "Linux servers", hint: "rsyslog or syslog-ng forwards what the host already logs" },
  { id: "windows", label: "Windows, macOS or any endpoint", hint: "the ExSIEM agent collects event logs and files" },
  { id: "network", label: "A firewall or network device", hint: "point its syslog output at this server" },
  { id: "app", label: "An application or cloud service", hint: "post events over HTTPS" },
  { id: "collector", label: "A collector you already run", hint: "OpenTelemetry, Filebeat or Winlogbeat" },
  { id: "netflow", label: "NetFlow / IPFIX", hint: "flow records from a router or switch" },
];

function Instructions({ kind, l }: { kind: Kind; l: Listeners | undefined }) {
  const host = l?.host ?? "<this-server>";
  const base = l?.baseUrl ?? "https://<this-server>";
  const udp = l?.syslog.udp ?? 5514, tcp = l?.syslog.tcp ?? 5514;
  if (kind === "linux") return (
    <div className="space-y-3">
      {l && !l.syslog.enabled && <p className="text-xs text-amber-700 dark:text-amber-300">Syslog is switched off on this server (SYSLOG_ENABLED=false) — turn it on first.</p>}
      <Snippet label={`1. On the Linux host, add this line (rsyslog, TCP ${tcp})`} code={`echo '*.* @@${host}:${tcp}' | sudo tee /etc/rsyslog.d/50-exsiem.conf && sudo systemctl restart rsyslog`} note="TCP, so nothing is lost if the network blips. Use a single @ for UDP." />
      <Snippet label="2. Send a test line" code={`logger -n ${host} -P ${udp} -d "exsiem test from $(hostname)"`} note="This proves the path to the port. The host's own logs follow as it writes them." />
    </div>
  );
  if (kind === "windows") return (
    <div className="space-y-3">
      <p className="text-sm">The agent is installed with a one-line command that carries this server's address and an enrollment token. Generate it on the Agents screen, run it on the machine, and the machine appears below when its first events arrive.</p>
      <Link href="/agents"><Button className="min-h-11" data-testid="button-add-source-agents">Get the install command</Button></Link>
    </div>
  );
  if (kind === "network") return (
    <div className="space-y-3">
      {l && !l.syslog.enabled && <p className="text-xs text-amber-700 dark:text-amber-300">Syslog is switched off on this server (SYSLOG_ENABLED=false) — turn it on first.</p>}
      <Snippet label="In the device's logging settings, set" code={`Syslog server: ${host}\nPort: ${udp} (UDP)  or  ${tcp} (TCP)\nFormat: its default, RFC 5424 or CEF`} note="Devices on private networks are accepted automatically. A device on a public address needs a Log Source with its address, or SYSLOG_TRUSTED_NETWORKS." />
    </div>
  );
  if (kind === "app") return (
    <div className="space-y-3">
      <Snippet label="Post events to" code={l?.hec.url ?? `${base}/services/collector/event`} note="Splunk HEC-compatible. Authenticate with a log source's token: create a source on the Log Sources tab to get one." />
      <Snippet label="Prove it with curl" code={`curl -s ${l?.hec.url ?? `${base}/services/collector/event`} -H "Authorization: Splunk <token>" -d '{"event":"exsiem test","sourcetype":"manual"}'`} />
    </div>
  );
  if (kind === "collector") return (
    <div className="space-y-3">
      <Snippet label="OpenTelemetry (OTLP/HTTP logs)" code={`OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=${l?.otlp.http ?? `${base}/v1/logs`}\nOTEL_EXPORTER_OTLP_HEADERS="authorization=Bearer <token>"`} />
      {l && !l.beats.enabled && <p className="text-xs text-amber-700 dark:text-amber-300">The Beats receiver is switched off on this server (BEATS_ENABLED).</p>}
      <Snippet label={`Filebeat / Winlogbeat (port ${l?.beats.port ?? 5044})`} code={`output.logstash:\n  hosts: ["${host}:${l?.beats.port ?? 5044}"]`} />
    </div>
  );
  return <Snippet label="On the router or switch, export flows to" code={`Collector: ${host}\nPort: ${l?.netflow.port ?? 2055} (UDP)\nVersion: NetFlow v5/v9 or IPFIX`} note="Flow records appear under Network Flow rather than as log sources, so they are not listed below." />;
}

/** Watches for sources heard from since the guide was opened. */
function Arrivals({ since }: { since: number }) {
  const { data, isError } = useQuery<StatusResponse>({
    queryKey: ["/api/log-sources/status", "since", since],
    queryFn: () => apiJson<StatusResponse>(`/api/log-sources/status?since=${since}`),
    refetchInterval: 3_000,
  });
  const [waited, setWaited] = useState(0);
  useEffect(() => { const t = setInterval(() => setWaited(Math.round((Date.now() - since) / 1000)), 1_000); return () => clearInterval(t); }, [since]);
  const arrived = data?.sources ?? [];
  return (
    <div className="space-y-2" data-testid="panel-arrivals">
      <h3 className="text-sm font-semibold text-foreground">Has it arrived?</h3>
      {isError ? <p className="text-sm text-muted-foreground">Could not check for arrivals.</p> : arrived.length === 0 ? (
        <div className="rounded-lg border border-dashed p-4 text-sm text-muted-foreground" data-testid="text-arrivals-waiting">
          <div className="flex items-center gap-2"><Loader2 className="h-4 w-4 animate-spin" /> Nothing yet — watching for the first event ({waited}s).</div>
          {waited >= 60 && (
            <p className="mt-2">
              Still nothing after a minute usually means the sender cannot reach this server: check that the port in the command above is open between them, and that the sender was restarted after the change.
            </p>
          )}
        </div>
      ) : (
        <ul className="divide-y rounded-lg border px-3" data-testid="list-arrivals">{arrived.map((s) => <StatusRow key={s.source} s={s} />)}</ul>
      )}
    </div>
  );
}

function TryLine() {
  const [line, setLine] = useState("");
  const tryIt = useMutation({ mutationFn: () => apiJson<TryLineResult>("/api/log-sources/try-line", "POST", { line }) });
  const r = tryIt.data;
  return (
    <div className="space-y-2" data-testid="panel-try-line">
      <h3 className="text-sm font-semibold text-foreground">Or paste one line</h3>
      <p className="text-xs text-muted-foreground">See which parser claims it and what ExSIEM reads from it, before sending anything. Nothing is stored.</p>
      <Textarea value={line} onChange={(e) => setLine(e.target.value)} rows={3} placeholder="Paste a single log line from the source" aria-label="A log line to try" className="font-mono text-xs" data-testid="input-try-line" />
      <Button className="min-h-11" disabled={!line.trim() || tryIt.isPending} onClick={() => tryIt.mutate()} data-testid="button-try-line">
        {tryIt.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : "Try it"}
      </Button>
      {tryIt.isError && <p className="text-sm text-destructive" data-testid="text-try-line-error">{tryIt.error instanceof Error ? tryIt.error.message : String(tryIt.error)}</p>}
      {r && !tryIt.isError && (
        <div className="space-y-2 rounded-lg border p-3 text-sm" data-testid="panel-try-line-result">
          <p className={r.recognised ? "text-foreground" : "text-amber-700 dark:text-amber-300"} data-testid="text-try-line-summary">{r.summary}</p>
          {r.fields.length > 0 && (
            <dl className="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-2" data-testid="list-try-line-fields">
              {r.fields.map((f) => (
                <div key={f.name} className="flex gap-2"><dt className="shrink-0 text-muted-foreground">{f.name}</dt><dd className="min-w-0 break-all font-mono text-xs">{f.value}</dd></div>
              ))}
            </dl>
          )}
          <p className="text-xs text-muted-foreground" data-testid="text-try-line-rules">
            {r.ruleInterest === "match" ? "A detection rule would fire on this event." : r.ruleInterest === "candidate" ? "A detection rule looks at events like this one." : "No enabled detection rule looks at this event."}
          </p>
          {!r.recognised && <Link href="/log-sources?tab=custom-parsers" className="inline-block py-2 text-primary hover:underline" data-testid="link-try-line-custom-parser">Teach ExSIEM this format</Link>}
        </div>
      )}
    </div>
  );
}

export function AddSourceGuide() {
  const [kind, setKind] = useState<Kind | null>(null);
  const [since, setSince] = useState<number | null>(null);
  const { data: listeners, isError } = useQuery<Listeners>({ queryKey: ["/api/log-sources/listeners"], staleTime: 60_000 });
  const choose = (k: Kind) => { setKind(k); setSince((s) => s ?? Date.now()); };
  return (
    <Card data-testid="card-add-source">
      <CardHeader>
        <CardTitle className="text-base">Add a source</CardTitle>
        <CardDescription>
          Pick what you are sending. The commands name the address and ports this server actually listens on{listeners?.host ? <> — it is reachable as <code className="text-foreground">{listeners.host}</code></> : null}.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        <div className="space-y-2">
          <h3 className="text-sm font-semibold text-foreground">What are you sending?</h3>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3" role="radiogroup" aria-label="What are you sending?">
            {KINDS.map((k) => (
              <button key={k.id} type="button" role="radio" aria-checked={kind === k.id} onClick={() => choose(k.id)} data-testid={`button-add-source-kind-${k.id}`}
                className={`min-h-11 rounded-lg border p-3 text-left transition-colors ${kind === k.id ? "border-primary bg-primary/5" : "hover:bg-muted"}`}>
                <div className="text-sm font-medium text-foreground">{k.label}</div>
                <div className="text-xs text-muted-foreground">{k.hint}</div>
              </button>
            ))}
          </div>
        </div>
        {kind && (
          <div className="space-y-2" data-testid="panel-add-source-instructions">
            <h3 className="text-sm font-semibold text-foreground">Do this</h3>
            {isError && <p className="text-xs text-muted-foreground">This server's addresses could not be read, so the defaults are shown — check them against docs/CONFIGURATION.md.</p>}
            <Instructions kind={kind} l={listeners} />
          </div>
        )}
        {since !== null && kind !== "netflow" && <Arrivals since={since} />}
        <TryLine />
      </CardContent>
    </Card>
  );
}
