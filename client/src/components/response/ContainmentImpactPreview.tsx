/**
 * What the logs show depending on the account or host about to be contained
 * (server/containmentImpact.ts). Asked for on demand, read before Execute.
 */
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Loader2, Network } from "lucide-react";

interface Impact {
  impact: "high" | "medium" | "low" | "unknown";
  headline: string;
  findings: string[];
  caveat: string;
}

const LABEL: Record<Impact["impact"], string> = { high: "High impact", medium: "Some impact", low: "Little seen to depend on it", unknown: "Not in the logs" };

export function ContainmentImpactPreview({ kind, target }: { kind: "user" | "host"; target: string }) {
  const [asked, setAsked] = useState<string | null>(null);
  const t = target.trim();
  const isAddress = /^[0-9a-fA-F:.]{3,45}$/.test(t) && /[.:]/.test(t);
  const params = kind === "user" ? `kind=user&target=${encodeURIComponent(t)}` : `kind=host&${isAddress ? "ip" : "host"}=${encodeURIComponent(t)}`;
  const { data, isFetching, isError } = useQuery<Impact>({ queryKey: [`/api/containment/impact?${params}`], enabled: !!t && asked === t });

  if (!t) return null;
  return (
    <div className="space-y-2 rounded border p-3 text-sm" data-testid="containment-impact-preview">
      {asked !== t ? (
        <Button variant="outline" size="sm" className="gap-2" onClick={() => setAsked(t)} data-testid="button-containment-impact">
          <Network className="h-3 w-3" /> What depends on this?
        </Button>
      ) : isFetching ? (
        <div className="flex items-center gap-2 text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> Reading the logs…</div>
      ) : isError || !data ? (
        <p className="text-destructive" data-testid="containment-impact-error">Could not read what depends on it. That is not a sign that nothing does.</p>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={data.impact === "high" ? "destructive" : "secondary"} data-testid="containment-impact-level">{LABEL[data.impact]}</Badge>
          </div>
          <p className="font-medium" data-testid="containment-impact-headline">{data.headline}</p>
          <ul className="list-disc space-y-1 pl-5 text-muted-foreground">
            {data.findings.map((f) => <li key={f}>{f}</li>)}
          </ul>
          <p className="text-xs text-muted-foreground">{data.caveat}</p>
        </>
      )}
    </div>
  );
}
