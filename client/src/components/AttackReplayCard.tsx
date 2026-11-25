/**
 * "Did this happen to anyone else?" — one offense, asked of the other tenants
 * the viewer may read (server/attackReplay.ts). Asked on demand: it searches
 * every tenant in scope, so it does not run just because the page opened.
 */
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { formatDateTime, formatNumber } from "@/lib/clock";
import { Loader2, Users } from "lucide-react";

interface ShapeMatch { entity: string; matched: string[]; of: number; firstSeen: string; lastSeen: string }
interface AddressHit { address: string; events: number; firstSeen: string; lastSeen: string }
interface Replay {
  days: number;
  tenantsSearched: number;
  replayedBy: string[];
  notes: string[];
  truncated: boolean;
  pattern: { shapes: string[]; routine: string[]; addresses: string[]; spanHours: number };
  tenants: Array<{ tenantId: string; tenantName?: string; shapeMatches: ShapeMatch[]; addressHits: AddressHit[] }>;
}

const actionName = (shape: string) => shape.split("|").slice(1).join("|") || shape;

export function AttackReplayCard({ offenseId }: { offenseId: string }) {
  const [asked, setAsked] = useState(false);
  const { data, isFetching, error } = useQuery<Replay>({ queryKey: [`/api/offenses/${offenseId}/replay`], enabled: asked, retry: false });

  return (
    <Card className="bg-card border-border" data-testid="attack-replay-card">
      <CardHeader className="pb-2 pt-4 px-4">
        <CardTitle className="text-sm font-semibold text-foreground/90 flex items-center gap-2">
          <Users className="h-4 w-4" /> Did this happen to anyone else?
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 px-4 pb-4 text-sm">
        {!asked ? (
          <>
            <p className="text-muted-foreground">
              Looks in the other tenants you can read for this offense&apos;s public addresses, and for its unusual
              actions done together by one account or host. A match is a lead to open in that tenant, not a finding.
            </p>
            <Button variant="outline" size="sm" onClick={() => setAsked(true)} data-testid="button-attack-replay">Ask the other tenants</Button>
          </>
        ) : isFetching ? (
          <div className="flex items-center gap-2 text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> Searching the other tenants…</div>
        ) : error || !data ? (
          <p className="text-muted-foreground" data-testid="attack-replay-unavailable">
            {error instanceof Error && error.message ? error.message : "The other tenants could not be searched."}{" "}
            This needs more than one tenant in view: from a parent tenant, switch to the aggregated view. A failed search says nothing about whether it happened elsewhere.
          </p>
        ) : (
          <>
            <p className="text-muted-foreground" data-testid="attack-replay-summary">
              Searched {formatNumber(data.tenantsSearched)} other tenant{data.tenantsSearched === 1 ? "" : "s"} over the last {data.days} days
              {data.replayedBy.length ? <> by {data.replayedBy.join(" and ")}</> : null}.
              {data.pattern.shapes.length ? <> Pattern: {data.pattern.shapes.slice(0, 8).map(actionName).join(", ")}{data.pattern.shapes.length > 8 ? "…" : ""}.</> : null}
            </p>
            {data.notes.map((n) => <p key={n} className="text-muted-foreground">{n}</p>)}
            {data.truncated ? <p className="text-amber-600">The search stopped at its row limit; later matches may be missing.</p> : null}
            {data.tenants.length === 0 ? (
              <p data-testid="attack-replay-none">Nothing matching was seen in the other tenants. That is what their logs show, not proof it did not happen there.</p>
            ) : data.tenants.map((t) => (
              <div key={t.tenantId} className="space-y-1 rounded border p-3" data-testid={`attack-replay-tenant-${t.tenantId}`}>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{t.tenantName ?? t.tenantId}</span>
                  {t.shapeMatches.length ? <Badge variant="destructive">same pattern</Badge> : <Badge variant="secondary">address only</Badge>}
                </div>
                {t.shapeMatches.map((m) => (
                  <div key={m.entity} className="text-muted-foreground">
                    {m.entity} did {m.matched.length} of the {m.of} actions between {formatDateTime(m.firstSeen)} and {formatDateTime(m.lastSeen)}: {m.matched.map(actionName).join(", ")}
                  </div>
                ))}
                {t.addressHits.map((h) => (
                  <div key={h.address} className="text-muted-foreground">
                    {h.address} appears in {formatNumber(h.events)} event{h.events === 1 ? "" : "s"}, last {formatDateTime(h.lastSeen)}
                  </div>
                ))}
              </div>
            ))}
          </>
        )}
      </CardContent>
    </Card>
  );
}
