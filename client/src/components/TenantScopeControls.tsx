/**
 * The aggregated tenant view's controls (tenant hierarchy, phase 3).
 *
 *   TenantScopeToggle — the top-bar switch between "This tenant" and "This
 *     tenant + N aggregated", shown only to a user whose home tenant has
 *     something aggregating to it (the server decides; this reads its answer).
 *   TenantBadge — the tenant a row belongs to, on every row of an aggregated
 *     list; renders nothing in the single-tenant view, where every row is
 *     the viewer's own.
 *   TenantFacet — the tenant filter of an aggregated list: the home tenant
 *     and every aggregating tenant, by name, never one below a link with
 *     aggregation off (the server does not send it).
 */
import { Building2, Layers } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { TenantPicker } from "@/components/TenantPicker";
import { AGGREGATED_SCOPE } from "@/lib/queryClient";
import { useAggregatedView, useAggregationScope, useTenantScopeMode } from "@/lib/tenantScope";

export function TenantScopeToggle() {
  const [mode, setMode] = useTenantScopeMode();
  const { data } = useAggregationScope();
  if (!data?.available) return null;
  const on = mode === AGGREGATED_SCOPE;
  const n = data.tenants.length;
  return (
    <Button
      variant={on ? "secondary" : "ghost"}
      size="sm"
      className="h-7 gap-1.5 px-2 text-xs"
      onClick={() => setMode(on ? "" : AGGREGATED_SCOPE)}
      title={on
        ? `Reading ${data.homeTenantName ?? "this tenant"} plus ${n} aggregating tenant${n === 1 ? "" : "s"}. Click for this tenant only.`
        : `Read this tenant plus the ${n} tenant${n === 1 ? "" : "s"} whose detections aggregate to it.`}
      aria-pressed={on}
      data-testid="tenant-scope-toggle"
      data-scope={on ? "aggregated" : "single"}
    >
      <Layers className="h-3.5 w-3.5 shrink-0" />
      <span className="truncate">{on ? `This tenant + ${n} aggregated` : "This tenant"}</span>
    </Button>
  );
}

export function TenantBadge({ tenantId, tenantName, className }: { tenantId?: string | null; tenantName?: string | null; className?: string }) {
  const { on } = useAggregatedView();
  if (!on || !tenantId) return null;
  return (
    <Badge variant="outline" className={`gap-1 font-normal ${className ?? ""}`} title={`Tenant: ${tenantName ?? tenantId}`} data-testid={`tenant-badge-${tenantId}`}>
      <Building2 className="h-3 w-3" />
      {tenantName ?? tenantId}
    </Badge>
  );
}

export function TenantFacet({ value, onChange, counts, className, testId }: {
  value: string;
  onChange: (tenantId: string) => void;
  /** Optional per-tenant numbers to show beside each name (the offense counts route's byTenant). */
  counts?: Record<string, number>;
  className?: string;
  testId?: string;
}) {
  const { on, scope } = useAggregatedView();
  if (!on || !scope) return null;
  const n = (id: string) => (counts && id in counts ? ` (${counts[id]})` : "");
  // One searchable list with a tick, not a dropdown to scroll: an MSSP's
  // aggregated view is routinely hundreds of tenants (components/TenantPicker).
  const options = [
    ...(scope.homeTenantId ? [{ id: scope.homeTenantId, name: scope.homeTenantName ?? "This tenant", hint: `this tenant${n(scope.homeTenantId)}` }] : []),
    ...scope.tenants.map((t) => ({ id: t.tenantId, name: t.tenantName, hint: `${t.access === "triage" ? "triage" : ""}${n(t.tenantId)}`.trim() || undefined })),
  ];
  return (
    <TenantPicker
      mode="single"
      options={options}
      extra={[{ id: "all", label: `All ${1 + scope.tenants.length} tenants` }]}
      selected={new Set([value || "all"])}
      onChange={(next) => { const [v] = [...next]; onChange(!v || v === "all" ? "" : v); }}
      placeholder="Tenant"
      label="Tenant"
      className={className}
      testId={testId ?? "select-scope-tenant"}
    />
  );
}
