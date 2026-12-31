import React, { useEffect, useState } from "react";
import { Link } from "wouter";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { RoleGuard } from "@/components/RoleGuard";
import SIEMNavigation from "@/components/SIEMNavigation";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { formatDateTime, formatNumber } from "@/lib/clock";
import { FlaskConical, History, Loader2, Play, Radio, Square } from "lucide-react";

// ── Types (server/logSimulator.ts) ────────────────────────────────────────────
interface Family { key: string; label: string; description: string; weight: number }
interface Campaign { key: string; label: string; description: string }
interface SimRun {
  id: string;
  config: { mode: "live" | "backfill"; families: string[]; campaigns: string[]; eps: number; durationSec: number; days: number; events: number };
  startedAt: string;
  endsAt: string | null;
  windowStart: string;
  windowEnd: string;
  state: "starting" | "running" | "finished" | "stopped" | "failed";
  finishedAt: string | null;
  reason: string | null;
  sent: number;
  target: number;
  progress: number;
  campaigns: number;
  iocSalted: number;
  iocsSeeded: { created: number; existing: number; failed: number } | null;
  /** Each simulated device as its own Log Sources row (server/logSimulator.ts). */
  sources?: { perDevice: boolean; devices: number; created: number; renamed: number; updated?: number; existing: number; reason: string | null } | null;
  landed: number | null;
  landedAt: string | null;
}
interface SimulatorState {
  families: Family[];
  campaigns: Campaign[];
  limits: { liveEpsMax: number; liveDurationMaxSec: number; backfillDaysMax: number; backfillEventsMin: number; backfillEventsMax: number; backfillCampaignsMax: number; backfillSendEps: number };
  syslog: { host: string; port: number; transport: string };
  running: boolean;
  run: SimRun | null;
  landingTenantId: string;
  canRun: boolean;
}

const DURATIONS: Array<[string, number]> = [
  ["5 minutes", 300], ["30 minutes", 1800], ["1 hour", 3600], ["2 hours", 7200],
  ["24 hours", 86400], ["3 days", 3 * 86400], ["7 days", 7 * 86400],
];
const n = (v: number) => formatNumber(v);

function LogSimulatorPage({ embedded }: { embedded: boolean }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const { data, isLoading, error } = useQuery<SimulatorState>({
    queryKey: ["/api/log-simulator"],
    queryFn: () => apiJson<SimulatorState>("/api/log-simulator"),
    // Keep polling for a while after a run ends: rows are written a few
    // seconds after they arrive, and the server recounts them then.
    refetchInterval: (q) => {
      const d = q.state.data as SimulatorState | undefined;
      if (d?.running) return 2000;
      const ended = d?.run?.finishedAt ? Date.parse(d.run.finishedAt) : 0;
      return ended && Date.now() - ended < 30_000 ? 3000 : false;
    },
  });

  const [mode, setMode] = useState<"backfill" | "live">("backfill");
  const [families, setFamilies] = useState<string[]>([]);
  const [campaigns, setCampaigns] = useState<string[]>([]);
  const [eps, setEps] = useState(20);
  const [durationSec, setDurationSec] = useState(3600);
  const [days, setDays] = useState(7);
  const [events, setEvents] = useState(20000);
  const [campaignCount, setCampaignCount] = useState(40);
  const [iocs, setIocs] = useState(true);

  // Everything selected until the catalog says otherwise.
  useEffect(() => {
    if (data && families.length === 0 && campaigns.length === 0) {
      setFamilies(data.families.map((f) => f.key));
      setCampaigns(data.campaigns.map((c) => c.key));
    }
  }, [data]); // only when the catalog arrives: the selections are the user's after that

  const refresh = () => qc.invalidateQueries({ queryKey: ["/api/log-simulator"] });
  const start = useMutation({
    mutationFn: () => apiJson("/api/log-simulator/start", "POST", {
      mode, families, campaigns, eps, durationSec, days, events, campaignCount, iocs,
    }),
    onSuccess: () => { toast({ title: "Simulation started" }); void refresh(); },
    onError: (e: Error) => toast({ title: "Could not start", description: e.message, variant: "destructive" }),
  });
  const stop = useMutation({
    mutationFn: () => apiJson("/api/log-simulator/stop", "POST", {}),
    onSuccess: () => { toast({ title: "Stopping the simulation" }); void refresh(); },
    onError: (e: Error) => toast({ title: "Could not stop", description: e.message, variant: "destructive" }),
  });

  const toggle = (list: string[], set: (v: string[]) => void, key: string) =>
    set(list.includes(key) ? list.filter((k) => k !== key) : [...list, key]);

  const run = data?.run ?? null;
  const running = !!data?.running;
  const L = data?.limits;
  const estSeconds = mode === "backfill" && L ? Math.ceil(events * 1.08 / L.backfillSendEps) : durationSec;

  const intro = (
    <div className="flex items-center justify-between gap-3">
      <div className="flex items-center gap-3">
        <div className="p-2 bg-muted rounded-lg"><FlaskConical className="h-5 w-5" /></div>
        <div>
          {!embedded && <h1 className="text-xl font-bold text-foreground">Log Simulator</h1>}
          <p className="text-sm text-muted-foreground">
            Send a simulated company's security logs through this server's own syslog listener: Palo Alto, FortiGate,
            Cisco and Check Point firewalls, CrowdStrike and Defender, Windows, Okta, Entra ID, Microsoft 365,
            Proofpoint, AWS and more, each in its product's own format. They go through the same parsers, rules,
            offenses and SOAR playbooks a real device's logs go through.
          </p>
        </div>
      </div>
      {running && (
        <Button size="sm" variant="destructive" onClick={() => stop.mutate()} disabled={stop.isPending} data-testid="button-stop-simulation">
          <Square className="h-4 w-4 mr-1" /> Stop
        </Button>
      )}
    </div>
  );

  const body = (
        <div className={embedded ? "space-y-6" : "flex-1 overflow-auto p-6 space-y-6"}>
          {embedded && intro}
          {isLoading && <div className="flex items-center gap-2 text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</div>}
          {error && <p className="text-destructive">{(error as Error).message}</p>}

          {run && <RunCard run={run} running={running} />}

          {data && (
            <Card>
              <CardHeader>
                <CardTitle>New run</CardTitle>
                <CardDescription>
                  Logs go to {data.syslog.transport.toUpperCase()} {data.syslog.host}:{data.syslog.port} and are filed in
                  the <span className="font-mono">{data.landingTenantId}</span> tenant, like any device with no Log Sources entry.
                  Addresses are documentation ranges (RFC 5737), never real hosts.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-6">
                {!data.canRun && (
                  <p className="text-sm text-destructive">
                    Only an admin of the {data.landingTenantId} tenant, or a superadmin, can start a run.
                  </p>
                )}

                <Tabs value={mode} onValueChange={(v) => setMode(v as "backfill" | "live")}>
                  <TabsList>
                    <TabsTrigger value="backfill" data-testid="tab-backfill"><History className="h-4 w-4 mr-1" /> Past days</TabsTrigger>
                    <TabsTrigger value="live" data-testid="tab-live"><Radio className="h-4 w-4 mr-1" /> Live stream</TabsTrigger>
                  </TabsList>
                  <TabsContent value="backfill" className="pt-4 grid gap-4 sm:grid-cols-3">
                    <Field label="Days of history" hint={`1–${L?.backfillDaysMax}`}>
                      <Input type="number" min={1} max={L?.backfillDaysMax} value={days} onChange={(e) => setDays(Number(e.target.value))} data-testid="input-days" />
                    </Field>
                    <Field label="Events" hint={`${n(L?.backfillEventsMin ?? 0)}–${n(L?.backfillEventsMax ?? 0)}`}>
                      <Input type="number" min={L?.backfillEventsMin} max={L?.backfillEventsMax} step={1000} value={events} onChange={(e) => setEvents(Number(e.target.value))} data-testid="input-events" />
                    </Field>
                    <Field label="Attack campaigns across the window" hint={`0–${L?.backfillCampaignsMax}`}>
                      <Input type="number" min={0} max={L?.backfillCampaignsMax} value={campaignCount} onChange={(e) => setCampaignCount(Number(e.target.value))} />
                    </Field>
                    <p className="sm:col-span-3 text-sm text-muted-foreground">
                      Each event carries its own past timestamp, so dashboards, searches and reports get history to show.
                      Sent at up to {n(L?.backfillSendEps ?? 0)} a second: about {Math.max(1, Math.round(estSeconds / 60))} minute(s) for this run.
                    </p>
                  </TabsContent>
                  <TabsContent value="live" className="pt-4 grid gap-4 sm:grid-cols-3">
                    <Field label="Events per second" hint={`1–${L?.liveEpsMax}`}>
                      <Input type="number" min={1} max={L?.liveEpsMax} value={eps} onChange={(e) => setEps(Number(e.target.value))} data-testid="input-eps" />
                    </Field>
                    <Field label="Run for">
                      <select className="h-10 w-full rounded-md border border-input bg-background px-3 text-sm" value={durationSec} onChange={(e) => setDurationSec(Number(e.target.value))} data-testid="select-duration">
                        {DURATIONS.map(([label, s]) => <option key={s} value={s}>{label}</option>)}
                      </select>
                    </Field>
                    <p className="sm:col-span-3 text-sm text-muted-foreground self-end">
                      About {n(eps * durationSec)} events at the current time. Attack campaigns start now and then
                      (about one every 50 seconds). It keeps running if you leave this page; stop it here.
                    </p>
                  </TabsContent>
                </Tabs>

                <div>
                  <h3 className="text-sm font-semibold mb-2">Log types</h3>
                  <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                    {data.families.map((f) => (
                      <label key={f.key} className="flex items-start gap-2 rounded-md border p-3 cursor-pointer">
                        <Checkbox checked={families.includes(f.key)} onCheckedChange={() => toggle(families, setFamilies, f.key)} data-testid={`family-${f.key}`} />
                        <span><span className="font-medium text-sm">{f.label}</span><br /><span className="text-xs text-muted-foreground">{f.description}</span></span>
                      </label>
                    ))}
                  </div>
                </div>

                <div>
                  <h3 className="text-sm font-semibold mb-2">Attack campaigns</h3>
                  <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                    {data.campaigns.map((c) => (
                      <label key={c.key} className="flex items-start gap-2 rounded-md border p-3 cursor-pointer">
                        <Checkbox checked={campaigns.includes(c.key)} onCheckedChange={() => toggle(campaigns, setCampaigns, c.key)} data-testid={`campaign-${c.key}`} />
                        <span><span className="font-medium text-sm">{c.label}</span><br /><span className="text-xs text-muted-foreground">{c.description}</span></span>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="flex items-start gap-3">
                  <Switch id="iocs" checked={iocs} onCheckedChange={setIocs} data-testid="switch-iocs" />
                  <Label htmlFor="iocs" className="font-normal">
                    <span className="font-medium">Seed indicators</span> — add 24 known-bad addresses, domains, hashes and
                    URLs to the IOC store (source <span className="font-mono">log-simulator</span>, tagged synthetic) and
                    work them into about 4% of events, so IOC matching fires.
                  </Label>
                </div>

                <Button onClick={() => start.mutate()} disabled={!data.canRun || running || start.isPending || families.length === 0} data-testid="button-start-simulation">
                  {start.isPending ? <Loader2 className="h-4 w-4 mr-1 animate-spin" /> : <Play className="h-4 w-4 mr-1" />}
                  {mode === "backfill" ? `Send ${n(events)} events over the past ${days} day(s)` : `Start streaming at ${eps}/s`}
                </Button>
                <p className="text-xs text-muted-foreground">
                  Simulated logs are real rows: they stay until retention removes them. Use a test server, or the
                  Docker trial, rather than one whose data you report on. The same generator runs from a shell
                  as <span className="font-mono">./generate_seclogs</span>.
                </p>
              </CardContent>
            </Card>
          )}
        </div>
  );

  if (embedded) return body;
  return (
    <div className="flex h-screen overflow-hidden">
      <SIEMNavigation title="Log Simulator" />
      <div className="flex-1 flex flex-col overflow-hidden">
        <div className="bg-background/80 backdrop-blur border-b border-border px-6 py-4 flex-shrink-0">{intro}</div>
        {body}
      </div>
    </div>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1">
      <Label className="text-sm">{label}{hint && <span className="text-muted-foreground font-normal"> ({hint})</span>}</Label>
      {children}
    </div>
  );
}

function RunCard({ run, running }: { run: SimRun; running: boolean }) {
  const badge = running ? "running" : run.state;
  return (
    <Card data-testid="card-simulation-run">
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center gap-2 text-base">
          {running ? "Current run" : "Last run"}
          <Badge variant={run.state === "failed" ? "destructive" : "secondary"}>{badge}</Badge>
          <span className="text-sm font-normal text-muted-foreground">
            {run.config.mode === "backfill" ? `past ${run.config.days} day(s)` : `live at ${run.config.eps}/s`} · started {formatDateTime(run.startedAt)}
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <Progress value={Math.round(run.progress * 100)} />
        <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6 text-sm">
          <Stat label="Sent" value={n(run.sent)} />
          <Stat label="Filed so far" value={run.landed === null ? "—" : n(run.landed)} />
          <Stat label="Campaigns" value={n(run.campaigns)} />
          <Stat label="Events with an indicator" value={n(run.iocSalted)} />
          <Stat label="Indicators seeded" value={run.iocsSeeded ? `${run.iocsSeeded.created} new, ${run.iocsSeeded.existing} existing` : "off"} />
          <Stat label="Log sources" value={!run.sources ? "—" : run.sources.perDevice ? `${run.sources.devices} devices` : "1 (shared)"} />
        </div>
        {run.sources && (
          <p className="text-sm text-muted-foreground" data-testid="text-sim-sources">
            {run.sources.perDevice
              ? <>Each device sends from its own address, so <Link href="/log-sources" className="underline">Log Sources</Link> lists
                  it with its own traffic ({run.sources.created} registered now, {run.sources.renamed} renamed from auto-discovered, {run.sources.updated ? `${run.sources.updated} renamed to the current device list, ` : ""}{run.sources.existing} already there).</>
              : <>Every device arrived through one connection, so Log Sources shows a single sender.</>}
            {run.sources.reason ? ` ${run.sources.reason}.` : ""}
          </p>
        )}
        {run.reason && <p className="text-sm text-muted-foreground">{run.reason}{run.finishedAt ? ` — ${formatDateTime(run.finishedAt)}` : ""}</p>}
        {/* Only once the server's after-the-end recount is in (8 s after it finished). */}
        {!running && run.landed !== null && run.landed < run.sent && run.landedAt && run.finishedAt
          && Date.parse(run.landedAt) - Date.parse(run.finishedAt) >= 5000 && (
          <p className="text-sm text-amber-600 dark:text-amber-400">
            Fewer rows filed than sent so far. Batches are written a few seconds after they arrive; if the gap stays,
            check whether SYSLOG_REQUIRE_SOURCE_MATCH refuses senders with no Log Sources entry.
          </p>
        )}
        <div className="flex flex-wrap gap-3 text-sm">
          <Link href="/live-logs" className="underline">Live logs</Link>
          <Link href="/siem-alerts" className="underline">Alerts</Link>
          <Link href="/offenses" className="underline">Offenses</Link>
        </div>
      </CardContent>
    </Card>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border p-2">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="font-semibold">{value}</div>
    </div>
  );
}

/** The Test logs tab of Log Sources (log-sources.tsx): the same screen, without a page header of its own. */
export function LogSimulatorTab() {
  return (
    <RoleGuard minimum="admin">
      <LogSimulatorPage embedded />
    </RoleGuard>
  );
}

/** The screen on its own, at /log-simulator. */
export default function LogSimulator() {
  return (
    <RoleGuard minimum="admin">
      <LogSimulatorPage embedded={false} />
    </RoleGuard>
  );
}
