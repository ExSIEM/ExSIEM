/**
 * Where did this source's logs go?
 *
 * The log gate stores some of what arrives and drops the rest — noise patterns,
 * gate rules, a relevance score, duplicates, rate limits. Until this section
 * existed nothing in the product showed that per source: a firewall whose
 * allowed-traffic records were all discarded and a firewall that had gone
 * quiet looked identical, and the gate's keep/drop rules (two of which ship
 * switched on) could only be seen through the API.
 *
 * Per source: what was stored, what was kept because a detection rule matches
 * it, what was dropped and why, with the last few dropped lines — each one a
 * button away from a keep rule. Below it, the gate rules themselves.
 */
import { Fragment, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { formatDateTime, formatNumber } from "@/lib/clock";
import { ChevronDown, ChevronRight, Loader2, Trash2 } from "lucide-react";

type DropClass = "noise" | "gate_rule" | "low_score" | "duplicate" | "rate" | "classifier";
interface Sample { line: string; at: number; reason: string; parser?: string; category?: string; level?: string }
interface SourceRow {
  source: string; lastSeen: number; windowStart: number;
  stored: number; keptByRule: number; dropped: Record<DropClass, number>; droppedTotal: number; droppedPct: number;
  samples: Partial<Record<DropClass, Sample[]>>;
}
interface VerdictsResponse {
  sources: SourceRow[]; totalSources: number; windowMs: number;
  gate: { enabled: boolean; minScore: number; keepsRuleMatches: boolean; reduction?: boolean };
}
interface GateRule {
  id: string; name: string; description?: string | null; type: "keep" | "drop"; pattern: string;
  source?: string | null; isEnabled: boolean | null; priority: number | null; matchCount: number | null; lastMatchAt?: string | null;
}

/** Order shown, the column heading, and what the reason means in plain words. */
export const DROP_REASONS: { key: DropClass; label: string; meaning: string }[] = [
  { key: "low_score", label: "Not security-relevant", meaning: "Nothing in the line scored as security-relevant, and no enabled detection rule matches it." },
  { key: "gate_rule", label: "Gate rule", meaning: "A drop rule in the list below matched the line." },
  { key: "noise", label: "Built-in noise", meaning: "A built-in noise pattern matched: health-check requests, time sync, scheduled housekeeping." },
  { key: "duplicate", label: "Duplicate", meaning: "The same event from the same source inside the duplicate window. The first one was stored." },
  { key: "rate", label: "Rate limit", meaning: "The source was sending faster than its rate limit allows." },
  { key: "classifier", label: "AI classifier", meaning: "The line's format was unknown and the AI classifier judged it noise." },
];

/**
 * A starting pattern for "keep lines like this": the syslog program name when
 * the line has one, otherwise the first word long enough to be a product or
 * event name (skipping a leading timestamp and the sender's own name). The
 * author edits it — this only saves typing.
 */
export function suggestKeepPattern(line: string, source: string): string {
  const body = line.replace(/^<\d+>/, "").replace(/^[A-Z][a-z]{2}\s+\d+\s+[\d:]+\s+/, "").replace(/^\d{4}-\d\d-\d\dT[\d:.+Z-]+\s+/, "");
  const esc = (w: string) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // A syslog line names its program after the host: `host prog[pid]:` — the
  // program is what these lines share; the host is one machine.
  const prog = /^\S+\s+([A-Za-z][\w./-]{2,})(?:\[\d+\])?:/.exec(body)?.[1];
  if (prog) return esc(prog);
  const words = body.match(/[A-Za-z][A-Za-z0-9_.-]{3,}/g) ?? [];
  const word = words.find((w) => w.toLowerCase() !== source.toLowerCase()) ?? "";
  return esc(word);
}

export function GateVerdictsSection() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [open, setOpen] = useState<string | null>(null);
  const [draft, setDraft] = useState<{ name: string; pattern: string; source: string; sample: string } | null>(null);

  const verdicts = useQuery<VerdictsResponse>({ queryKey: ["/api/gate-verdicts"], refetchInterval: 30_000 });
  const rules = useQuery<GateRule[]>({ queryKey: ["/api/gate-rules"] });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["/api/gate-rules"] });
    void qc.invalidateQueries({ queryKey: ["/api/gate-verdicts"] });
  };
  const failed = (what: string) => (e: unknown) =>
    toast({ title: what, description: e instanceof Error ? e.message : String(e), variant: "destructive" });

  const createRule = useMutation({
    mutationFn: (d: { name: string; pattern: string; source: string }) =>
      // A gate rule's `source` is itself a regular expression: name this source exactly.
      apiJson("/api/gate-rules", "POST", {
        name: d.name, type: "keep", pattern: d.pattern, priority: 50, isEnabled: true,
        source: d.source.trim() ? `^${d.source.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$` : null,
      }),
    onSuccess: () => { setDraft(null); refresh(); toast({ title: "Keep rule saved", description: "Matching lines are stored from now on (within 30 seconds)." }); },
    onError: failed("Could not save the rule"),
  });
  const toggleRule = useMutation({
    mutationFn: (r: GateRule) => apiJson(`/api/gate-rules/${r.id}`, "PUT", { isEnabled: !(r.isEnabled ?? true) }),
    onSuccess: refresh, onError: failed("Could not change the rule"),
  });
  const deleteRule = useMutation({
    mutationFn: (id: string) => apiJson(`/api/gate-rules/${id}`, "DELETE"),
    onSuccess: refresh, onError: failed("Could not delete the rule"),
  });

  if (verdicts.isLoading) {
    return <Card><CardContent className="pt-6 text-sm text-muted-foreground">Loading…</CardContent></Card>;
  }
  if (verdicts.isError || !verdicts.data) {
    return (
      <Card><CardContent className="pt-6 text-sm text-muted-foreground" data-testid="text-gate-verdicts-unavailable">
        What the log gate stored and dropped is shown to administrators.
      </CardContent></Card>
    );
  }
  const data = verdicts.data;
  const sum = (f: (s: SourceRow) => number) => data.sources.reduce((n, s) => n + f(s), 0);
  const stored = sum((s) => s.stored), dropped = sum((s) => s.droppedTotal), keptByRule = sum((s) => s.keptByRule);
  const seen = stored + dropped;
  const hours = Math.round(data.windowMs / 3_600_000);

  return (
    <div className="space-y-4">
      {/* Which mode the numbers below were produced in. Off is the default:
          the gate keeps every accepted event, so "dropped" can only be a drop
          rule, an empty line or a sender's retry. */}
      <p className="text-sm text-muted-foreground" data-testid="text-gate-reduction-mode">
        {data.gate.reduction
          ? "Volume reduction is on (LOG_GATE_REDUCTION=on): the gate also drops built-in noise patterns, low-score events no rule matches, repeated text and over-rate sources."
          : "Every accepted event is stored. Only a drop rule below, an empty line, or a byte-identical record sent again is not. Volume reduction (LOG_GATE_REDUCTION) is off."}
      </p>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <Card><CardContent className="pt-6">
          <div className="text-2xl font-bold" data-testid="text-gate-seen">{formatNumber(seen)}</div>
          <p className="text-xs text-muted-foreground">Lines received</p>
        </CardContent></Card>
        <Card><CardContent className="pt-6">
          <div className="text-2xl font-bold" data-testid="text-gate-stored">{formatNumber(stored)}</div>
          <p className="text-xs text-muted-foreground">Stored</p>
        </CardContent></Card>
        <Card><CardContent className="pt-6">
          <div className="text-2xl font-bold" data-testid="text-gate-dropped">
            {formatNumber(dropped)}{seen > 0 && <span className="text-sm font-normal text-muted-foreground"> ({Math.round((100 * dropped) / seen)}%)</span>}
          </div>
          <p className="text-xs text-muted-foreground">Dropped by the gate</p>
        </CardContent></Card>
        <Card><CardContent className="pt-6">
          <div className="text-2xl font-bold" data-testid="text-gate-kept-by-rule">{formatNumber(keptByRule)}</div>
          <p className="text-xs text-muted-foreground">Stored only because a detection rule matches</p>
        </CardContent></Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Stored and dropped, by source</CardTitle>
          <CardDescription>
            Most-dropped first. Counts cover the last {hours} hours on this server and start again when it restarts.
            {!data.gate.enabled && " The gate is switched off (LOG_GATE_ENABLED=false): everything that parses is stored."}
            {data.gate.enabled && !data.gate.keepsRuleMatches && " LOG_GATE_KEEP_RULE_MATCHES is off: a line a detection rule matches can still be dropped for a low score."}
            {" "}Open a source to see the last lines dropped for each reason.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {data.sources.length === 0 ? (
            <p className="text-sm text-muted-foreground" data-testid="text-gate-no-sources">Nothing has passed through the gate since this server started.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm" data-testid="table-gate-verdicts">
                <thead>
                  <tr className="border-b text-left text-muted-foreground">
                    <th className="py-2 pr-2 w-6" />
                    <th className="py-2 pr-4">Source</th>
                    <th className="py-2 pr-4">Stored</th>
                    <th className="py-2 pr-4">Dropped</th>
                    {DROP_REASONS.map((r) => <th key={r.key} className="py-2 pr-4" title={r.meaning}>{r.label}</th>)}
                    <th className="py-2 pr-4">Kept by a rule</th>
                  </tr>
                </thead>
                <tbody>
                  {data.sources.map((s) => {
                    const isOpen = open === s.source;
                    return (
                      <Fragment key={s.source}>
                        <tr className="border-b last:border-0 cursor-pointer hover:bg-muted/40" onClick={() => setOpen(isOpen ? null : s.source)} data-testid={`row-gate-source-${s.source}`}>
                          <td className="py-2 pr-2">{isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}</td>
                          <td className="py-2 pr-4 font-medium">{s.source}</td>
                          <td className="py-2 pr-4">{formatNumber(s.stored)}</td>
                          <td className="py-2 pr-4">
                            {formatNumber(s.droppedTotal)}
                            <span className={`ml-1 text-xs ${s.droppedPct >= 90 && s.droppedTotal >= 20 ? "text-destructive font-medium" : "text-muted-foreground"}`}>({s.droppedPct}%)</span>
                          </td>
                          {DROP_REASONS.map((r) => <td key={r.key} className="py-2 pr-4 text-muted-foreground">{s.dropped[r.key] ? formatNumber(s.dropped[r.key]) : "—"}</td>)}
                          <td className="py-2 pr-4 text-muted-foreground">{s.keptByRule ? formatNumber(s.keptByRule) : "—"}</td>
                        </tr>
                        {isOpen && (
                          <tr className="border-b bg-muted/20">
                            <td />
                            <td colSpan={4 + DROP_REASONS.length} className="py-3 pr-4 space-y-3" data-testid={`panel-gate-samples-${s.source}`}>
                              {DROP_REASONS.filter((r) => s.dropped[r.key] > 0).length === 0 && (
                                <p className="text-sm text-muted-foreground">Nothing from this source has been dropped.</p>
                              )}
                              {DROP_REASONS.filter((r) => s.dropped[r.key] > 0).map((r) => (
                                <div key={r.key}>
                                  <p className="text-sm"><span className="font-medium">{r.label}</span> — {formatNumber(s.dropped[r.key])}. <span className="text-muted-foreground">{r.meaning}</span></p>
                                  {(s.samples[r.key] ?? []).slice().reverse().map((smp, i) => (
                                    <div key={i} className="mt-1 flex items-start gap-2">
                                      <div className="flex-1 min-w-0">
                                        <pre className="text-xs whitespace-pre-wrap break-all rounded bg-background border p-2" data-testid={`text-gate-sample-${r.key}-${i}`}>{smp.line}</pre>
                                        <p className="text-xs text-muted-foreground mt-0.5">
                                          {formatDateTime(new Date(smp.at))}
                                          {smp.parser ? ` · read by ${smp.parser}` : " · not parsed"}
                                          {smp.category ? ` · ${smp.category}` : ""}{smp.level ? ` · ${smp.level}` : ""}
                                        </p>
                                      </div>
                                      <Button size="sm" variant="outline" className="shrink-0" data-testid={`button-keep-like-${r.key}-${i}`}
                                        onClick={(e) => { e.stopPropagation(); setDraft({ name: `Keep ${s.source}`, pattern: suggestKeepPattern(smp.line, s.source), source: s.source, sample: smp.line }); }}>
                                        Keep lines like this
                                      </Button>
                                    </div>
                                  ))}
                                </div>
                              ))}
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Gate rules</CardTitle>
          <CardDescription>
            A keep rule stores every matching line; a drop rule discards it. Lower priority numbers are checked first, and the
            first match decides. Two VMware rules ship switched on — switch the drop rule off to store all VMware logs.
            A change takes effect within 30 seconds.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {rules.isLoading ? <p className="text-sm text-muted-foreground">Loading…</p> : (rules.data ?? []).length === 0 ? (
            <p className="text-sm text-muted-foreground" data-testid="text-no-gate-rules">No gate rules.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm" data-testid="table-gate-rules">
                <thead>
                  <tr className="border-b text-left text-muted-foreground">
                    <th className="py-2 pr-4">On</th><th className="py-2 pr-4">Rule</th><th className="py-2 pr-4">Does</th>
                    <th className="py-2 pr-4">Pattern</th><th className="py-2 pr-4">Priority</th><th className="py-2 pr-4">Matched</th><th className="py-2 pr-2" />
                  </tr>
                </thead>
                <tbody>
                  {[...(rules.data ?? [])].sort((a, b) => (a.priority ?? 100) - (b.priority ?? 100)).map((r) => (
                    <tr key={r.id} className="border-b last:border-0 align-top" data-testid={`row-gate-rule-${r.id}`}>
                      <td className="py-2 pr-4">
                        <Switch checked={r.isEnabled ?? true} disabled={toggleRule.isPending} onCheckedChange={() => toggleRule.mutate(r)} data-testid={`switch-gate-rule-${r.id}`} aria-label={`${r.name} enabled`} />
                      </td>
                      <td className="py-2 pr-4">
                        <div className="font-medium">{r.name}</div>
                        {r.description && <div className="text-xs text-muted-foreground max-w-md">{r.description}</div>}
                        {r.source && <div className="text-xs text-muted-foreground">Source: {r.source}</div>}
                      </td>
                      <td className="py-2 pr-4"><span className={r.type === "drop" ? "text-destructive" : ""}>{r.type === "drop" ? "Drops" : "Keeps"}</span></td>
                      <td className="py-2 pr-4 font-mono text-xs break-all max-w-sm">{r.pattern}</td>
                      <td className="py-2 pr-4">{r.priority ?? 100}</td>
                      <td className="py-2 pr-4">{formatNumber(r.matchCount ?? 0)}</td>
                      <td className="py-2 pr-2">
                        <Button size="icon" variant="ghost" disabled={deleteRule.isPending} onClick={() => deleteRule.mutate(r.id)} data-testid={`button-delete-gate-rule-${r.id}`} aria-label={`Delete ${r.name}`}>
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={draft !== null} onOpenChange={(o) => { if (!o) setDraft(null); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Keep lines like this</DialogTitle>
            <DialogDescription>Every line from this source that matches the pattern is stored, whatever its score.</DialogDescription>
          </DialogHeader>
          {draft && (() => {
            let matches = false, bad = false;
            try { matches = draft.pattern.length > 0 && new RegExp(draft.pattern, "i").test(draft.sample); } catch { bad = true; }
            return (
              <div className="space-y-3">
                <pre className="text-xs whitespace-pre-wrap break-all rounded bg-muted p-2">{draft.sample}</pre>
                <div className="space-y-1">
                  <Label htmlFor="gate-keep-name">Name</Label>
                  <Input id="gate-keep-name" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} data-testid="input-gate-keep-name" />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="gate-keep-pattern">Lines matching (regular expression, case-insensitive)</Label>
                  <Input id="gate-keep-pattern" className="font-mono" value={draft.pattern} onChange={(e) => setDraft({ ...draft, pattern: e.target.value })} data-testid="input-gate-keep-pattern" />
                  <p className={`text-xs ${bad || !matches ? "text-destructive" : "text-muted-foreground"}`} data-testid="text-gate-keep-check">
                    {bad ? "That is not a valid regular expression." : !draft.pattern ? "Enter the text these lines share." : matches ? "Matches the line above." : "Does not match the line above."}
                  </p>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="gate-keep-source">Only from source (leave empty for every source)</Label>
                  <Input id="gate-keep-source" value={draft.source} onChange={(e) => setDraft({ ...draft, source: e.target.value })} data-testid="input-gate-keep-source" />
                </div>
                <DialogFooter>
                  <Button variant="outline" onClick={() => setDraft(null)}>Cancel</Button>
                  <Button disabled={bad || !matches || !draft.name.trim() || createRule.isPending} onClick={() => createRule.mutate(draft)} data-testid="button-save-gate-keep">
                    {createRule.isPending && <Loader2 className="h-4 w-4 mr-1 animate-spin" />}Save keep rule
                  </Button>
                </DialogFooter>
              </div>
            );
          })()}
        </DialogContent>
      </Dialog>
    </div>
  );
}
