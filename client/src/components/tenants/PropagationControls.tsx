/**
 * Policy propagation controls shared by every page that authors content the
 * tenant hierarchy can push down (detection rules, suppression rules, saved
 * searches, SOAR playbooks, custom parsers): the two switches an owner sets,
 * the badges a list row carries, the opt-out button a child gets, and the
 * hook that says whether this workspace has anything below it to reach.
 *
 * The switches are offered only where they can reach something (the
 * workspace has descendants); an inherited row is read-only and marked with
 * the owner's NAME — the only thing about the parent a child's page shows.
 */
import { useQuery } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import type { PropagatedContentKind, PropagationTypeCounts } from "@shared/tenantHierarchy";

export interface PropagationScope {
  tenantId: string | null;
  descendants: number;
  inheritedVisible: boolean;
  types: Record<PropagatedContentKind, PropagationTypeCounts>;
}

/** This workspace's place in the hierarchy: how many tenants its content reaches, and what it inherits per kind. */
export function usePropagationScope(): { scope: PropagationScope | undefined; hasDescendants: boolean } {
  const { data } = useQuery<PropagationScope>({
    queryKey: ["/api/tenant-hierarchy/propagation"],
    staleTime: 60_000,
    retry: false,
  });
  return { scope: data, hasDescendants: (data?.descendants ?? 0) > 0 };
}

export interface PropagationFlags { appliesToChildren: boolean; childMayDisable: boolean }

const KIND_WORDS: Record<string, { it: string; effect: string }> = {
  rule: { it: "rule", effect: "Evaluated for every tenant below this one whose links have policy propagation on — from this one rule, never a copy. Alerts land in the child." },
  suppression: { it: "suppression rule", effect: "Suppresses alerts in every tenant below this one whose links have policy propagation on — from this one rule, never a copy. Its hits are counted here." },
  savedSearch: { it: "saved search", effect: "Listed and runnable on demand in every tenant below this one whose links have policy propagation on, over that tenant's own events. The schedule and alerting stay here." },
  playbook: { it: "playbook", effect: "Fired by alerts and offenses in every tenant below this one whose links have policy propagation on, and run THERE with that tenant's own connectors — never this tenant's. Its run counters add up the estate." },
  parser: { it: "parser", effect: "Parses the events of every tenant below this one whose links have policy propagation on, compiled once. Its match counter is kept here." },
};

/** The two switches an owner sets. Render only where `hasDescendants` is true and the item is the tenant's own. */
export function PropagationSwitches({ kind, value, onChange, idPrefix = kind }: {
  kind: keyof typeof KIND_WORDS; value: PropagationFlags; onChange: (next: PropagationFlags) => void; idPrefix?: string;
}) {
  const words = KIND_WORDS[kind];
  return (
    <div className="rounded-md border border-border p-3 space-y-3" data-testid={`editor-propagation-${idPrefix}`}>
      <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Child tenants</p>
      <div className="flex items-start justify-between gap-3">
        <div>
          <Label htmlFor={`switch-${idPrefix}-applies-to-children`} className="text-sm font-medium">Applies to child tenants</Label>
          <p className="text-xs text-muted-foreground mt-0.5">{words.effect} Edit it here and every child follows at the next refresh.</p>
        </div>
        <Switch id={`switch-${idPrefix}-applies-to-children`} checked={value.appliesToChildren}
          onCheckedChange={(checked) => onChange({ appliesToChildren: checked, childMayDisable: checked ? value.childMayDisable : false })}
          data-testid={`switch-${idPrefix}-applies-to-children`} />
      </div>
      <div className="flex items-start justify-between gap-3">
        <div>
          <Label htmlFor={`switch-${idPrefix}-child-may-disable`} className="text-sm font-medium">Children may disable it</Label>
          <p className="text-xs text-muted-foreground mt-0.5">Lets a child tenant opt out of this {words.it} for itself. Off, a child can see it (where the link allows) but never switch it off.</p>
        </div>
        <Switch id={`switch-${idPrefix}-child-may-disable`} checked={value.childMayDisable} disabled={!value.appliesToChildren}
          onCheckedChange={(checked) => onChange({ ...value, childMayDisable: checked })}
          data-testid={`switch-${idPrefix}-child-may-disable`} />
      </div>
    </div>
  );
}

/** "Inherited from <owner>" on a row a child sees read-only, with its opt-out state. */
export function InheritedBadge({ id, from, optedOut, kind }: { id: string; from?: string | null; optedOut?: boolean; kind: keyof typeof KIND_WORDS }) {
  return (
    <>
      <Badge variant="outline" className="text-sky-600 border-sky-500/50" data-testid={`badge-inherited-${id}`}
        title={`This ${KIND_WORDS[kind].it} belongs to the parent tenant and is read-only here`}>
        Inherited from {from ?? "parent tenant"}
      </Badge>
      {optedOut && (
        <Badge variant="secondary" data-testid={`badge-opted-out-${id}`} title={`Your tenant opted out: this ${KIND_WORDS[kind].it} no longer applies here`}>Opted out</Badge>
      )}
    </>
  );
}

/** "Applies to N child tenants · M opted out" on an owner's propagated row. */
export function PropagatedBadge({ id, reaches, optOutCount, childMayDisable }: { id: string; reaches?: number; optOutCount?: number; childMayDisable?: boolean }) {
  const n = reaches ?? 0;
  return (
    <Badge variant="outline" className="text-emerald-600 border-emerald-500/50" data-testid={`badge-propagated-${id}`}
      title={`In force for the ${n} tenant(s) below through links with propagation on${childMayDisable ? "; children may opt out" : ""}`}>
      Applies to {n} child tenant{n === 1 ? "" : "s"}{(optOutCount ?? 0) > 0 ? ` · ${optOutCount} opted out` : ""}
    </Badge>
  );
}

/** The child's "Opt out" / "Opt back in" button, offered only where the owner allows it. */
export function OptOutButton({ id, optedOut, pending, onToggle }: { id: string; optedOut: boolean; pending?: boolean; onToggle: (optOut: boolean) => void }) {
  return (
    <Button size="sm" variant="outline" onClick={() => onToggle(!optedOut)} disabled={pending}
      data-testid={`btn-opt-${optedOut ? "in" : "out"}-${id}`}
      title={optedOut ? "Apply this inherited item to your tenant again" : "Stop applying this inherited item to your tenant (the parent allows it)"}>
      {optedOut ? "Opt back in" : "Opt out"}
    </Button>
  );
}
