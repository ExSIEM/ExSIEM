/**
 * The answers to "can I trust what this SIEM holds?", where they are asked:
 *
 *   IngestLedgerCard   what came in per source, what was stored, where the rest went
 *   SourceClocksCard   sources whose event times disagree with when they arrive
 *   AlertSealBadge     is this alert what it was when it was raised
 *   RuleRetroLine      what a rule would have done over the past two weeks
 *   WhyNotPanel        why a rule did, or did not, fire on one stored event
 *
 * Each reads one endpoint of server/assuranceRoutes.ts and shows what it says,
 * including what it says it cannot tell.
 */
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiJson, queryClient } from "@/lib/queryClient";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { formatDateTime, formatNumber } from "@/lib/clock";
import { CheckCircle2, AlertTriangle, Clock, ShieldCheck, ShieldAlert, History, HelpCircle, Loader2 } from "lucide-react";

interface LedgerRow {
  tenantId: string; tenantName?: string; source: string; received: number; filtered: number; filteredBy: Record<string, number>;
  accepted: number; stored: number; replayed: number; onDisk: number; dropped: number; inFlight: number; lostBeforeWriter: number; notGated: number;
  verdict: "balanced" | "in_flight" | "on_disk" | "loss";
}
interface RefusedSender { sender: string; tenantId: string | null; total: number; byReason: Record<string, number>; lastHour: string }
interface Ledger { hours: number; sources: LedgerRow[]; totals: LedgerRow; moreSources: number; refused: { senders: RefusedSender[]; total: number; reasons: Record<string, string> } | null; node: { writerDropped: number; spoolRefusedDiskFull: number; spoolBytesWaiting: number; listenersDown: string[] } }

const VERDICT: Record<LedgerRow["verdict"], { label: string; variant: "outline" | "secondary" | "destructive" }> = {
  balanced: { label: "All accounted for", variant: "outline" },
  in_flight: { label: "Settling", variant: "secondary" },
  on_disk: { label: "Waiting on disk", variant: "secondary" },
  loss: { label: "Lines lost", variant: "destructive" },
};

export function IngestLedgerCard() {
  const [hours, setHours] = useState(24);
  const { data, isLoading, error } = useQuery<Ledger>({ queryKey: [`/api/assurance/ledger?hours=${hours}`], refetchInterval: 60_000, retry: false });
  const t = data?.totals;
  return (
    <Card data-testid="card-ingest-ledger">
      <CardHeader className="pb-2">
        <CardTitle className="text-base flex items-center justify-between gap-2">
          <span>Ingest ledger — what came in and where it went</span>
          <span className="flex gap-1">
            {[1, 24, 168].map((h) => (
              <Button key={h} size="sm" variant={hours === h ? "default" : "outline"} onClick={() => setHours(h)} data-testid={`button-ledger-${h}h`}>{h === 1 ? "1 h" : h === 24 ? "24 h" : "7 d"}</Button>
            ))}
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {isLoading && <p className="text-muted-foreground flex items-center gap-2"><Loader2 className="h-4 w-4 animate-spin" /> Reading the ledger…</p>}
        {error && <p className="text-red-500" data-testid="text-ledger-error">The ledger could not be read. That says nothing about whether lines were lost.</p>}
        {t && (
          <>
            <div className="flex flex-wrap items-center gap-x-6 gap-y-1" data-testid="text-ledger-totals">
              <Badge variant={VERDICT[t.verdict].variant}>{VERDICT[t.verdict].label}</Badge>
              <span>Received <b>{formatNumber(t.received)}</b></span>
              <span>Filtered on purpose <b>{formatNumber(t.filtered)}</b></span>
              <span>Stored <b>{formatNumber(t.stored + t.replayed)}</b></span>
              {t.onDisk > 0 && <span>Waiting on disk <b>{formatNumber(t.onDisk)}</b></span>}
              {t.inFlight !== 0 && <span>Settling <b>{formatNumber(t.inFlight)}</b></span>}
              {(t.dropped > 0 || t.lostBeforeWriter > 0) && <span className="text-red-500">Lost <b>{formatNumber(t.dropped + t.lostBeforeWriter)}</b></span>}
            </div>
            {data!.sources.length === 0 && <p className="text-muted-foreground">Nothing has been received in this window.</p>}
            {data!.sources.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="text-muted-foreground text-left">
                    <tr><th className="py-1 pr-3">Source</th><th className="pr-3">Received</th><th className="pr-3">Filtered</th><th className="pr-3">Stored</th><th className="pr-3">On disk</th><th className="pr-3">Lost</th><th>Account</th></tr>
                  </thead>
                  <tbody>
                    {data!.sources.slice(0, 50).map((s) => (
                      <tr key={`${s.tenantId}/${s.source}`} className="border-t" data-testid={`row-ledger-${s.source}`}>
                        <td className="py-1 pr-3">
                          <span className="font-mono break-all">{s.source}</span>
                          {s.tenantName ? <span className="block text-muted-foreground">{s.tenantName}</span> : null}
                          {/* On a phone the last columns are off the screen, and the verdict is the one that matters. */}
                          <span className={`sm:hidden block mt-0.5 text-[10px] uppercase tracking-wide whitespace-nowrap ${s.verdict === "loss" ? "text-red-500 font-semibold" : "text-muted-foreground"}`}>{VERDICT[s.verdict].label}</span>
                        </td>
                        <td className="pr-3">{formatNumber(s.received)}{s.notGated > 0 ? <span className="text-muted-foreground" title="Reached the store without passing the ingest gate"> +{formatNumber(s.notGated)}</span> : null}</td>
                        <td className="pr-3" title={Object.entries(s.filteredBy).map(([k, v]) => `${k}: ${v}`).join(", ")}>{formatNumber(s.filtered)}</td>
                        <td className="pr-3">{formatNumber(s.stored + s.replayed)}</td>
                        <td className="pr-3">{s.onDisk > 0 ? formatNumber(s.onDisk) : "—"}</td>
                        <td className={`pr-3 ${s.dropped + s.lostBeforeWriter > 0 ? "text-red-500 font-semibold" : ""}`}>{s.dropped + s.lostBeforeWriter > 0 ? formatNumber(s.dropped + s.lostBeforeWriter) : "—"}</td>
                        <td><Badge variant={VERDICT[s.verdict].variant}>{VERDICT[s.verdict].label}</Badge></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {(data!.sources.length > 50 || data!.moreSources > 0) && <p className="text-xs text-muted-foreground">Showing the first 50 of {formatNumber(data!.sources.length + data!.moreSources)} sources; any with a loss are listed first.</p>}
            {data!.refused && data!.refused.senders.length > 0 && (
              <div data-testid="list-ledger-refused">
                <p className="font-medium text-red-500">Turned away before the gate: {formatNumber(data!.refused.total)} from {formatNumber(data!.refused.senders.length)} sender{data!.refused.senders.length === 1 ? "" : "s"}</p>
                <ul className="text-xs space-y-0.5 mt-1">
                  {data!.refused.senders.slice(0, 20).map((r) => (
                    <li key={`${r.sender}/${r.tenantId ?? ""}`} data-testid={`row-refused-${r.sender}`}>
                      <span className="font-mono">{r.sender}</span> — {Object.entries(r.byReason).map(([k, v]) => `${formatNumber(v)} ${data!.refused!.reasons[k] ?? k}`).join("; ")}
                      <span className="text-muted-foreground"> · last {formatDateTime(r.lastHour)}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <p className="text-xs text-muted-foreground">
              Counted from the ingest gate onward, per hour. {data!.refused && data!.refused.senders.length > 0 ? "Syslog turned away before the gate is listed by sender above." : "No syslog was turned away before the gate in this window."} The rest has nobody to be filed under and is counted for the whole node since it started:
              {" "}writer could not keep <b>{formatNumber(data!.node.writerDropped)}</b>, spool refused (disk full) <b>{formatNumber(data!.node.spoolRefusedDiskFull)}</b>
              {data!.node.listenersDown.length > 0 ? <>, <span className="text-red-500">not listening: {data!.node.listenersDown.join(", ")}</span></> : null}.
            </p>
          </>
        )}
      </CardContent>
    </Card>
  );
}

interface ClockRow { applied?: number | null; appliedAt?: string | null; appliedBy?: string | null; tenantId: string; tenantName?: string; source: string; kind: "ok" | "ahead" | "timezone" | "behind" | "late"; offsetSeconds: number; samples: number; correctionSeconds: number; detail: string; lastEventAt: string }

export function SourceClocksCard() {
  const { data, error } = useQuery<{ sources: ClockRow[]; wrong: number }>({ queryKey: ["/api/assurance/source-clocks"], refetchInterval: 120_000, retry: false });
  const wrong = (data?.sources ?? []).filter((s) => s.kind === "ahead" || s.kind === "timezone" || s.kind === "behind");
  const late = (data?.sources ?? []).filter((s) => s.kind === "late");
  const [busy, setBusy] = useState<string | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const span = (sec: number) => { const a = Math.abs(sec), h = Math.floor(a / 3600), m = Math.round((a % 3600) / 60); return h ? (m ? `${h} h ${m} min` : `${h} h`) : a >= 120 ? `${m} min` : `${Math.round(a)} s`; };
  const setCorrection = async (s: ClockRow, apply: boolean) => {
    setBusy(s.source); setFailed(null);
    try { await apiJson("/api/assurance/source-clocks/correction", "POST", { source: s.source, apply }); await queryClient.invalidateQueries({ queryKey: ["/api/assurance/source-clocks"] }); }
    catch (e: any) { setFailed(String(e?.message ?? e).slice(0, 300)); }
    finally { setBusy(null); }
  };
  return (
    <Card data-testid="card-source-clocks">
      <CardHeader className="pb-2"><CardTitle className="text-base flex items-center gap-2"><Clock className="h-4 w-4" /> Source clocks</CardTitle></CardHeader>
      <CardContent className="space-y-2 text-sm">
        {error && <p className="text-red-500">The clock readings could not be read.</p>}
        {data && wrong.length === 0 && <p className="text-muted-foreground flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-green-500" /> Of {formatNumber(data.sources.length)} source(s) with enough events to judge, none has event times that disagree with arrival.</p>}
        {wrong.map((s) => (
          <div key={`${s.tenantId}/${s.source}`} className="border rounded p-2" data-testid={`row-clock-${s.source}`}>
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-amber-500" />
              <span className="font-mono">{s.source}</span>
              {s.tenantName && <span className="text-muted-foreground">· {s.tenantName}</span>}
              <Badge variant="destructive">{s.kind === "timezone" ? "Timezone" : s.kind === "ahead" ? "Clock ahead" : "Clock behind"}</Badge>
            </div>
            <p className="text-xs text-muted-foreground mt-1">{s.detail} Seen over {formatNumber(s.samples)} events, last {formatDateTime(s.lastEventAt)}.</p>
            <div className="flex flex-wrap items-center gap-2 mt-2 text-xs">
              {s.applied ? (
                <>
                  <span data-testid={`text-clock-applied-${s.source}`}>Being corrected: its event times are shifted by {s.applied > 0 ? "+" : "−"}{span(s.applied)}, since {s.appliedAt ? formatDateTime(s.appliedAt) : "it was applied"}{s.appliedBy ? ` (${s.appliedBy})` : ""}. The time the source gave is kept with each event.</span>
                  <Button size="sm" variant="outline" disabled={busy === s.source} onClick={() => void setCorrection(s, false)} data-testid={`button-clock-stop-${s.source}`}>Stop correcting</Button>
                </>
              ) : (
                <Button size="sm" variant="outline" disabled={busy === s.source} onClick={() => void setCorrection(s, true)} data-testid={`button-clock-apply-${s.source}`}>
                  Correct its times by {s.correctionSeconds > 0 ? "+" : "−"}{span(s.correctionSeconds)} from now on
                </Button>
              )}
            </div>
          </div>
        ))}
        {late.length > 0 && <p className="text-xs text-muted-foreground">{formatNumber(late.length)} source(s) deliver late by varying amounts ({late.slice(0, 5).map((s) => s.source).join(", ")}{late.length > 5 ? "…" : ""}). That is a batch collector or a backlog, not a clock fault.</p>}
        {failed && <p className="text-xs text-red-500" data-testid="text-clock-correction-error">Not changed: {failed}</p>}
        <p className="text-xs text-muted-foreground">Nothing is rewritten unless a correction is applied here. Applied, it shifts that source's event times from then on, only while they are still off by that much, and never what is already stored. Fixing the clock or the zone at the source is the real fix.</p>
      </CardContent>
    </Card>
  );
}

interface SealVerdict { state: "sealed" | "pending" | "not_sealed" | "tampered"; reason: string; sealedAt: string | null; changedSinceCreation: Array<{ field: string; atCreation: unknown; now: unknown }> }

export function AlertSealBadge({ alertId }: { alertId: string }) {
  const { data } = useQuery<SealVerdict>({ queryKey: [`/api/assurance/alert-seals/${alertId}`], retry: false });
  if (!data) return null;
  const show = (v: unknown) => (Array.isArray(v) ? v.join(", ") : String(v ?? "—"));
  return (
    <div className="text-xs space-y-1" data-testid="alert-seal">
      <div className="flex items-center gap-2">
        {data.state === "tampered" ? <ShieldAlert className="h-4 w-4 text-red-500" /> : <ShieldCheck className={`h-4 w-4 ${data.state === "sealed" ? "text-green-500" : "text-muted-foreground"}`} />}
        <Badge variant={data.state === "tampered" ? "destructive" : data.state === "sealed" ? "outline" : "secondary"} data-testid="badge-alert-seal">
          {data.state === "sealed" ? "Sealed at creation" : data.state === "pending" ? "Seal pending" : data.state === "not_sealed" ? "Not sealed" : "Seal does not verify"}
        </Badge>
        <span className="text-muted-foreground">{data.reason}</span>
      </div>
      {data.changedSinceCreation.map((c) => (
        <p key={c.field} className="pl-6 text-muted-foreground" data-testid={`text-seal-change-${c.field}`}>
          <b>{c.field}</b> was “{show(c.atCreation)}” when the alert was raised; it is now “{show(c.now)}”.
        </p>
      ))}
    </div>
  );
}

interface Retro { status: "done" | "waiting" | "none"; ranAt?: string; reason?: string; days?: number; firings?: number; matchingEvents?: number; firstFiringAt?: string | null; truncated?: boolean; coveredFrom?: string | null }

export function RuleRetroLine({ ruleId }: { ruleId: string }) {
  const { data } = useQuery<Retro>({ queryKey: [`/api/correlation-rules/${ruleId}/retro`], retry: false });
  if (!data || data.status === "none") return null;
  return (
    <p className="text-xs flex items-start gap-2 text-muted-foreground" data-testid="text-rule-retro">
      <History className="h-4 w-4 shrink-0 mt-0.5" />
      {data.status === "waiting" ? <span>This rule is being replayed over the past {`${data.days ?? 14}`} days.</span> : (
        <span>
          Replayed over the last {data.days} days when it was {data.reason} ({formatDateTime(data.ranAt!)}):{" "}
          {data.firings! > 0
            ? <b className="text-amber-600">it would have fired {formatNumber(data.firings!)} time(s), first {formatDateTime(data.firstFiringAt!)}.</b>
            : <>it would not have fired ({formatNumber(data.matchingEvents ?? 0)} matching event(s)).</>}
          {data.truncated ? <> The replay stopped early and covers from {formatDateTime(data.coveredFrom!)}.</> : null}
        </span>
      )}
    </p>
  );
}

interface WhyNot { outcome: "fired" | "did_not_fire" | "would_fire"; because: string; steps: Array<{ step: string; pass: boolean; detail: string }> }

export function WhyNotPanel({ ruleId }: { ruleId: string }) {
  const [eventId, setEventId] = useState("");
  const [asked, setAsked] = useState("");
  const { data, isFetching, error } = useQuery<WhyNot>({ queryKey: [`/api/correlation-rules/${ruleId}/why-not?eventId=${encodeURIComponent(asked)}`], enabled: asked.length > 0, retry: false });
  return (
    <div className="space-y-2 border rounded p-3" data-testid="panel-why-not">
      <p className="text-sm font-medium flex items-center gap-2"><HelpCircle className="h-4 w-4" /> Why didn’t it fire on a stored event?</p>
      <div className="flex gap-2">
        <Input value={eventId} onChange={(e) => setEventId(e.target.value)} placeholder="Event id (from the log viewer)" className="font-mono text-xs" data-testid="input-why-not-event" />
        <Button size="sm" disabled={!eventId.trim() || isFetching} onClick={() => setAsked(eventId.trim())} data-testid="button-why-not">{isFetching ? <Loader2 className="h-4 w-4 animate-spin" /> : "Ask"}</Button>
      </div>
      {error && asked && <p className="text-xs text-red-500" data-testid="text-why-not-error">No answer: the rule or the event was not found, or the rule cannot be evaluated.</p>}
      {data && (
        <div className="text-xs space-y-1" data-testid="text-why-not-answer">
          <p className={data.outcome === "did_not_fire" ? "text-amber-600 font-medium" : "font-medium"}>{data.because}</p>
          {data.steps.map((s, i) => (
            <p key={i} className={s.pass ? "text-muted-foreground" : "text-red-500"}>{s.pass ? "✓" : "✗"} {s.detail}</p>
          ))}
        </div>
      )}
    </div>
  );
}
