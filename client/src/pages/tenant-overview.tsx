/**
 * Tenant Overview — the MSSP estate as a graph and as a table: parent tenants
 * over their child tenants at any depth, and the switches on each child's link
 * to its parent. Select a tenant to see its parent, its children and its link.
 *
 * A superadmin sees every tenant, can put a tenant under a parent, move it, or
 * make it top-level again. An administrator of a parent tenant sees their own
 * tenant and everything below it — never anything above it — and can change
 * the switches of any link below them that they manage. The server decides all
 * of this (server/routes/tenantHierarchy.ts); the page only shows what it is
 * told it may do.
 */
import { TenantPicker } from "@/components/TenantPicker";
import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useLocation } from "wouter";
import { Network, Table2, Search, Minus, Plus, ChevronsDownUp, ChevronsUpDown, ExternalLink, Building2 } from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { RoleGuard } from "@/components/RoleGuard";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useToast } from "@/hooks/use-toast";
import { apiJson, setSelectedTenant } from "@/lib/queryClient";
import { cn } from "@/lib/utils";
import {
  ACCESS_LABEL, HierarchyLegend, TenantHierarchyGraph, TenantHierarchyTable,
  initialCollapsed, layoutTenantGraph, visibleTenantNodes,
  type HierarchyNodeView, type TenantHierarchyData,
} from "@/components/tenants/TenantHierarchyViews";
import { PROPAGATED_CONTENT_KINDS, PROPAGATED_CONTENT_LABEL } from "@shared/tenantHierarchy";

const QUERY_KEY = ["/api/tenant-hierarchy"];
const TOP_LEVEL = "__top_level__";
const TABLE_PAGE = 200;

type LinkPatch = Partial<{
  policyPropagationEnabled: boolean;
  detectionAggregationEnabled: boolean;
  parentAccess: "manage" | "triage";
  parentVisibleToChild: boolean;
}>;

function SwitchRow({ id, label, help, checked, disabled, onChange }: {
  id: string; label: string; help: string; checked: boolean; disabled: boolean; onChange: (v: boolean) => void;
}) {
  return (
    <div className="flex items-start justify-between gap-3 py-2">
      <div className="min-w-0">
        <Label htmlFor={id} className="text-sm font-medium">{label}</Label>
        <p className="mt-0.5 text-xs text-muted-foreground">{help}</p>
      </div>
      <div className="flex items-center gap-2 pt-0.5">
        <span className="text-xs text-muted-foreground">{checked ? "Enabled" : "Disabled"}</span>
        <Switch id={id} data-testid={id} checked={checked} disabled={disabled} onCheckedChange={onChange} />
      </div>
    </div>
  );
}

function DetailsPanel({ node, data, byId, onSelect, onPatch, onSetParent, onClearParent, busy }: {
  node: HierarchyNodeView;
  data: TenantHierarchyData;
  byId: Map<string, HierarchyNodeView>;
  onSelect: (id: string) => void;
  onPatch: (id: string, patch: LinkPatch) => void;
  onSetParent: (id: string, parentId: string) => void;
  onClearParent: (id: string) => void;
  busy: boolean;
}) {
  const [, navigate] = useLocation();
  const children = data.nodes.filter((n) => n.parentTenantId === node.id);
  const parent = node.parentTenantId ? byId.get(node.parentTenantId) : undefined;
  const link = node.link;
  const editable = node.canEditLink && !busy;

  // Superadmin: candidate parents are every tenant except this one and the
  // tenants below it (the server refuses a cycle either way; this just does
  // not offer one).
  const below = useMemo(() => {
    const out = new Set<string>([node.id]);
    const start = data.nodes.findIndex((n) => n.id === node.id);
    for (let i = start + 1; i < data.nodes.length && data.nodes[i].depth > node.depth; i++) out.add(data.nodes[i].id);
    return out;
  }, [data.nodes, node.id, node.depth]);
  const candidates = useMemo(
    () => data.nodes.filter((n) => !below.has(n.id)).sort((a, b) => a.name.localeCompare(b.name)),
    [data.nodes, below],
  );
  const [parentChoice, setParentChoice] = useState<string>(node.parentTenantId ?? TOP_LEVEL);
  useEffect(() => { setParentChoice(node.parentTenantId ?? TOP_LEVEL); }, [node.id, node.parentTenantId]);

  const setAccess = (v: "manage" | "triage") => {
    if (v === "triage" && !data.caller.isSuperAdmin &&
        !window.confirm(`Set ${node.name} to triage? Your tenant's users will be at most analysts there, and you will no longer be able to change this link — a superadmin will have to.`)) return;
    onPatch(node.id, { parentAccess: v });
  };

  return (
    <Card data-testid="hierarchy-details">
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center gap-2 text-base">
          <Building2 className="h-4 w-4 text-sky-500" />
          <span className="truncate" data-testid="details-name">{node.name}</span>
        </CardTitle>
        <p className="font-mono text-[11px] text-muted-foreground">{node.id}</p>
        <div className="flex flex-wrap gap-1.5 pt-1">
          <Badge variant="outline">{node.childCount > 0 ? "Parent tenant" : "Tenant"}</Badge>
          <Badge variant="outline" data-testid="details-access">{ACCESS_LABEL[node.access]}</Badge>
        </div>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        <div>
          <p className="text-xs uppercase tracking-wide text-muted-foreground">Path</p>
          <p className="mt-0.5">{node.path.join(" › ")}</p>
        </div>
        <div>
          <p className="text-xs uppercase tracking-wide text-muted-foreground">Parent</p>
          {parent ? (
            <button type="button" className="mt-0.5 text-sky-600 hover:underline dark:text-sky-400" onClick={() => onSelect(parent.id)} data-testid="details-parent">
              {parent.name}
            </button>
          ) : (
            <p className="mt-0.5 text-muted-foreground" data-testid="details-parent">
              {data.caller.isSuperAdmin ? "None — top-level" : node.access === "home" ? "Not shown — your tenant's parent is not visible from it" : "—"}
            </p>
          )}
        </div>
        <div>
          <p className="text-xs uppercase tracking-wide text-muted-foreground">Children ({children.length})</p>
          {children.length === 0 ? (
            <p className="mt-0.5 text-muted-foreground">None</p>
          ) : (
            <ul className="mt-1 max-h-40 space-y-0.5 overflow-y-auto" data-testid="details-children">
              {children.map((c) => (
                <li key={c.id}>
                  <button type="button" className="text-sky-600 hover:underline dark:text-sky-400" onClick={() => onSelect(c.id)}>{c.name}</button>
                  {c.childCount > 0 && <span className="text-xs text-muted-foreground"> · {c.descendantCount} below</span>}
                  {c.propagation && (
                    <span className="text-xs text-muted-foreground" data-testid={`details-child-${c.id}-inherits`}>
                      {" "}· inherits {c.propagation.rulesInherited} rule{c.propagation.rulesInherited === 1 ? "" : "s"}
                      {c.propagation.rulesOptedOut > 0 && <>, opted out of {c.propagation.rulesOptedOut}</>}
                    </span>
                  )}
                  {/* Detection aggregation (phase 3): this child's own link, and the open
                      offenses this tenant currently sees from it in the aggregated view. */}
                  {c.aggregation && (
                    <span className="text-xs text-muted-foreground" data-testid={`details-child-${c.id}-aggregation`} data-aggregates={c.aggregation.toParent ? "on" : "off"}>
                      {c.aggregation.toParent
                        ? <> · aggregates {c.aggregation.openOffenses} open offense{c.aggregation.openOffenses === 1 ? "" : "s"} here</>
                        : <> · <span className="text-amber-700 dark:text-amber-400">not aggregated</span> ({c.aggregation.openOffenses} open offense{c.aggregation.openOffenses === 1 ? "" : "s"} stay{c.aggregation.openOffenses === 1 ? "s" : ""} with it)</>}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          )}
          {node.aggregation && node.childCount > 0 && (
            <p className="mt-1 text-xs text-muted-foreground" data-testid="details-aggregation-summary">
              In the aggregated view ("This tenant + N aggregated" in the top bar) this tenant's users read its own {node.aggregation.openOffenses} open offense{node.aggregation.openOffenses === 1 ? "" : "s"} plus those of every tenant below it whose links aggregate at every hop.
            </p>
          )}
        </div>

        {node.propagation && (
          <div className="rounded-md border border-border p-3" data-testid="details-propagation">
            <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Policy propagation</p>
            <p className="mt-1 text-sm">
              <span data-testid="details-rules-propagated">{node.propagation.rulesPropagated}</span>
              {" "}detection rule{node.propagation.rulesPropagated === 1 ? "" : "s"} marked <em>applies to child tenants</em>
              {node.childCount > 0 ? " — evaluated for every tenant below through links with propagation on, from this tenant's own rows" : " (no children to reach yet)"}.
            </p>
            {node.propagation.rulesInherited > 0 && (
              <p className="mt-1 text-sm">
                Inherits <span data-testid="details-rules-inherited">{node.propagation.rulesInherited}</span> rule{node.propagation.rulesInherited === 1 ? "" : "s"} from above
                {node.propagation.rulesOptedOut > 0 && <>, opted out of <span data-testid="details-rules-opted-out">{node.propagation.rulesOptedOut}</span></>}.
              </p>
            )}
            {/* Phase 2b: the same three numbers for every kind that propagates, in one table. Agent policies
                are per agent group with no tenant-level default, so they have no row. */}
            {node.propagation.types && (
              <table className="mt-2 w-full text-xs" data-testid="details-propagation-types">
                <thead>
                  <tr className="text-muted-foreground">
                    <th className="py-0.5 text-left font-medium">Kind</th>
                    <th className="py-0.5 text-right font-medium">Propagated</th>
                    <th className="py-0.5 text-right font-medium">Inherited</th>
                    <th className="py-0.5 text-right font-medium">Opted out</th>
                  </tr>
                </thead>
                <tbody>
                  {PROPAGATED_CONTENT_KINDS.map((kind) => {
                    const c = node.propagation!.types[kind];
                    return (
                      <tr key={kind} data-testid={`details-propagation-${kind}`}>
                        <td className="py-0.5 capitalize">{PROPAGATED_CONTENT_LABEL[kind].plural}</td>
                        <td className="py-0.5 text-right tabular-nums" data-testid={`details-${kind}-propagated`}>{c?.propagated ?? 0}</td>
                        <td className="py-0.5 text-right tabular-nums" data-testid={`details-${kind}-inherited`}>{c?.inherited ?? 0}</td>
                        <td className="py-0.5 text-right tabular-nums" data-testid={`details-${kind}-opted-out`}>{c?.optedOut ?? 0}</td>
                      </tr>
                    );
                  })}
                  <tr className="text-muted-foreground" data-testid="details-propagation-policies">
                    <td className="py-0.5">Agent policies</td>
                    <td className="py-0.5 text-right" colSpan={3}>not a tenant-level object: an agent's config is its group's template under its own overrides</td>
                  </tr>
                </tbody>
              </table>
            )}
          </div>
        )}

        {link && (
          <div className="rounded-md border border-border p-3" data-testid="details-link">
            <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Link to {parent?.name ?? "parent"}</p>
            {!node.canEditLink && (
              <p className="mt-1 text-xs text-amber-600 dark:text-amber-400" data-testid="details-link-readonly">
                Read-only for you: you can change a link only while you manage the tenant it belongs to.
              </p>
            )}
            <div className="divide-y divide-border">
              <SwitchRow id="switch-propagation" label="Policy propagation from parent"
                help="In effect now for detection rules, suppression rules, saved searches, SOAR playbooks and custom parsers: what a tenant above marks as applying to child tenants is in force here from the parent's own row — rules alert here, suppressions silence here, playbooks run here with this tenant's connectors, parsers parse this tenant's events, saved searches run here on demand. Off cuts everything below this link."
                checked={link.policyPropagationEnabled} disabled={!editable}
                onChange={(v) => onPatch(node.id, { policyPropagationEnabled: v })} />
              <SwitchRow id="switch-aggregation" label="Detection aggregation to parent"
                help="In effect now. On: this tenant's offenses, alerts, cases, dashboard counts and Log Search results appear in the parent's aggregated view (read from the parent's own tenant, with the access the links give). Off cuts everything below this link out of that view."
                checked={link.detectionAggregationEnabled} disabled={!editable}
                onChange={(v) => onPatch(node.id, { detectionAggregationEnabled: v })} />
              <div className="flex items-start justify-between gap-3 py-2">
                <div className="min-w-0">
                  <Label className="text-sm font-medium">Parent access</Label>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    In effect now. Manage: the parent's users keep their own role here. Triage: at most analyst — view and triage only.
                  </p>
                </div>
                <Select value={link.parentAccess} onValueChange={(v) => setAccess(v as "manage" | "triage")} disabled={!editable}>
                  <SelectTrigger className="w-28" data-testid="select-parent-access"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="manage">Manage</SelectItem>
                    <SelectItem value="triage">Triage</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <SwitchRow id="switch-parent-visible" label="Parent visible to child"
                help="In effect now: lets this tenant list the rules it inherits, read-only, marked with the parent's name. Off, they are evaluated but listed nowhere. It never shows the parent's own data."
                checked={link.parentVisibleToChild} disabled={!editable}
                onChange={(v) => onPatch(node.id, { parentVisibleToChild: v })} />
            </div>
          </div>
        )}

        {data.caller.canSetParents && (
          <div className="rounded-md border border-border p-3" data-testid="details-set-parent">
            <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Parent tenant (superadmin)</p>
            <div className="mt-2 flex items-center gap-2">
              <TenantPicker
                mode="single"
                options={candidates.map((c) => ({ id: c.id, name: c.path[c.path.length - 1] ?? c.id, path: c.path.slice(0, -1) }))}
                extra={[{ id: TOP_LEVEL, label: "None — top-level" }]}
                selected={new Set(parentChoice ? [parentChoice] : [])}
                onChange={(next) => { const [v] = [...next]; if (v) setParentChoice(v); }}
                placeholder="Choose a parent"
                label="Parent tenant"
                className="flex-1"
                testId="select-parent"
              />
              <Button
                size="sm"
                disabled={busy || parentChoice === (node.parentTenantId ?? TOP_LEVEL)}
                data-testid="button-save-parent"
                onClick={() => (parentChoice === TOP_LEVEL ? onClearParent(node.id) : onSetParent(node.id, parentChoice))}
              >
                Save
              </Button>
            </div>
            <p className="mt-1.5 text-xs text-muted-foreground">
              A tenant cannot be placed under itself or anything below it. Moving it to a new parent starts the link from the defaults (manage, propagation and aggregation on).
            </p>
          </div>
        )}

        {!data.caller.isSuperAdmin && (node.access === "manage" || node.access === "triage") && (
          <Button variant="outline" size="sm" className="w-full" data-testid="button-open-tenant"
            onClick={() => { setSelectedTenant(node.id); navigate("/"); }}>
            <ExternalLink className="mr-2 h-3.5 w-3.5" /> Work in {node.name}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function TenantOverview({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { data, isLoading, error } = useQuery<TenantHierarchyData>({ queryKey: QUERY_KEY, retry: false });
  const [view, setView] = useState<"graph" | "table">("graph");
  const [query, setQuery] = useState("");
  const [collapsed, setCollapsed] = useState<Set<string> | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const graphBox = useRef<HTMLDivElement>(null);
  const [tableLimit, setTableLimit] = useState(TABLE_PAGE);

  const nodes = data?.nodes ?? [];
  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  // The first time data arrives, fold a large estate down to its top levels.
  useEffect(() => { if (data && collapsed === null) setCollapsed(initialCollapsed(data.nodes)); }, [data, collapsed]);
  useEffect(() => { if (data && !selectedId && data.roots.length) setSelectedId(data.roots[0]); }, [data, selectedId]);

  const folded = collapsed ?? new Set<string>();
  const { nodes: shown, matches } = useMemo(() => visibleTenantNodes(nodes, folded, query), [nodes, folded, query]);
  const selected = selectedId ? byId.get(selectedId) : undefined;

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: QUERY_KEY });
    void queryClient.invalidateQueries({ queryKey: ["/api/tenant-hierarchy/switchable"] });
  };
  const onError = (e: any) => toast({ title: "Not changed", description: e?.message ?? "The change was refused", variant: "destructive" });
  const patch = useMutation({
    mutationFn: ({ id, body }: { id: string; body: LinkPatch }) => apiJson(`/api/tenant-hierarchy/${encodeURIComponent(id)}/link`, "PATCH", body),
    onSuccess: () => { refresh(); toast({ title: "Link updated" }); },
    onError,
  });
  const setParent = useMutation({
    mutationFn: ({ id, parentTenantId }: { id: string; parentTenantId: string }) =>
      apiJson(`/api/tenant-hierarchy/${encodeURIComponent(id)}/parent`, "PUT", { parentTenantId }),
    onSuccess: () => { refresh(); toast({ title: "Parent set" }); },
    onError,
  });
  const clearParent = useMutation({
    mutationFn: (id: string) => apiJson(`/api/tenant-hierarchy/${encodeURIComponent(id)}/parent`, "DELETE"),
    onSuccess: () => { refresh(); toast({ title: "Tenant is now top-level" }); },
    onError,
  });
  const busy = patch.isPending || setParent.isPending || clearParent.isPending;

  // Fit the shown graph into its box, so a large estate can be seen whole.
  const fit = () => {
    const el = graphBox.current;
    if (!el) return;
    const { width, height } = layoutTenantGraph(shown);
    const box = { w: el.clientWidth - 8, h: Math.max(el.clientHeight, window.innerHeight * 0.7) - 8 };
    setZoom(Math.max(0.2, Math.min(1, +(Math.min(box.w / width, box.h / height)).toFixed(2))));
  };
  const toggle = (id: string) => setCollapsed((prev) => {
    const next = new Set(prev ?? []);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  });
  const select = (id: string) => {
    setSelectedId(id);
    // Selecting something hidden under a folded parent unfolds the way to it.
    setCollapsed((prev) => {
      if (!prev || prev.size === 0) return prev;
      const next = new Set(prev);
      let cur = byId.get(id);
      while (cur?.parentTenantId) { next.delete(cur.parentTenantId); cur = byId.get(cur.parentTenantId); }
      return next;
    });
  };

  return (
    <RoleGuard minimum="admin" fallback="page">
      <div>
        {!embedded && <SIEMNavigation title="Tenant Overview" icon={Network} backTo="/tenants" />}
        <PageContainer wide>
          <div className="flex flex-col gap-1">
            <h1 className="text-xl font-semibold text-foreground">Tenant Overview</h1>
            <p className="text-sm text-muted-foreground">
              {data?.caller.isSuperAdmin
                ? "Every tenant, and which parent each one sits under. Select a tenant to see its link and change it."
                : "Your tenant and every tenant below it. Your users work in these tenants from the tenant switcher; what they may do in each follows the links shown here."}
            </p>
          </div>

          {error && (
            <Card><CardContent className="py-6 text-sm text-red-500">{(error as Error).message || "The tenant hierarchy could not be loaded."}</CardContent></Card>
          )}
          {isLoading && <Card><CardContent className="py-6 text-sm text-muted-foreground">Loading the tenant hierarchy…</CardContent></Card>}

          {data && !data.caller.isSuperAdmin && data.nodes.length === 1 && (
            <Card data-testid="hierarchy-empty">
              <CardContent className="py-4 text-sm text-muted-foreground">
                No tenants are below yours. A superadmin places tenants under a parent here; once some are below yours,
                your users can work in them from the tenant switcher.
              </CardContent>
            </Card>
          )}

          {data && (
            <>
              <HierarchyLegend counts={data.counts} />

              <div className="flex flex-wrap items-center gap-2">
                <div className="inline-flex rounded-md border border-border p-0.5" role="tablist" aria-label="View">
                  <Button size="sm" variant={view === "graph" ? "secondary" : "ghost"} role="tab" aria-selected={view === "graph"}
                    data-testid="tab-graph" onClick={() => setView("graph")}>
                    <Network className="mr-1.5 h-3.5 w-3.5" /> Graph
                  </Button>
                  <Button size="sm" variant={view === "table" ? "secondary" : "ghost"} role="tab" aria-selected={view === "table"}
                    data-testid="tab-table" onClick={() => setView("table")}>
                    <Table2 className="mr-1.5 h-3.5 w-3.5" /> Table
                  </Button>
                </div>
                <div className="relative min-w-[220px] flex-1 sm:max-w-xs">
                  <Search className="pointer-events-none absolute left-2 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
                  <Input value={query} onChange={(e) => { setQuery(e.target.value); setTableLimit(TABLE_PAGE); }}
                    placeholder="Find a tenant by name or id…" className="h-9 pl-7" data-testid="input-hierarchy-search" />
                </div>
                <Button size="sm" variant="outline" onClick={() => setCollapsed(new Set())} data-testid="button-expand-all">
                  <ChevronsUpDown className="mr-1.5 h-3.5 w-3.5" /> Expand all
                </Button>
                <Button size="sm" variant="outline" onClick={() => setCollapsed(new Set(nodes.filter((n) => n.depth >= 1 && n.childCount > 0).map((n) => n.id)))}
                  data-testid="button-collapse-all">
                  <ChevronsDownUp className="mr-1.5 h-3.5 w-3.5" /> Collapse
                </Button>
                {view === "graph" && (
                  <div className="flex items-center gap-1">
                    <Button size="icon-sm" variant="ghost" aria-label="Zoom out" onClick={() => setZoom((z) => Math.max(0.2, +(z - 0.15).toFixed(2)))}><Minus className="h-3.5 w-3.5" /></Button>
                    <span className="w-10 text-center text-xs tabular-nums text-muted-foreground">{Math.round(zoom * 100)}%</span>
                    <Button size="icon-sm" variant="ghost" aria-label="Zoom in" onClick={() => setZoom((z) => Math.min(2, +(z + 0.15).toFixed(2)))}><Plus className="h-3.5 w-3.5" /></Button>
                    <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" data-testid="button-fit" onClick={fit}>Fit</Button>
                  </div>
                )}
                <span className="ml-auto text-xs text-muted-foreground" data-testid="hierarchy-shown">
                  {query ? `${matches.size} match${matches.size === 1 ? "" : "es"} · ` : ""}{shown.length} of {nodes.length} shown
                </span>
              </div>

              <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_360px]">
                <div className="min-w-0">
                  {view === "graph" ? (
                    <div ref={graphBox} className={cn("overflow-auto rounded-md border border-border bg-muted/20")} style={{ maxHeight: "70vh" }}>
                      <TenantHierarchyGraph nodes={shown} allNodes={nodes} selectedId={selectedId} matches={matches}
                        collapsed={folded} onSelect={select} onToggle={toggle} zoom={zoom} />
                    </div>
                  ) : (
                    <>
                      <TenantHierarchyTable nodes={shown} byId={byId} selectedId={selectedId} onSelect={select} limit={tableLimit} />
                      {shown.length > tableLimit && (
                        <div className="mt-2 flex justify-center">
                          <Button variant="outline" size="sm" onClick={() => setTableLimit((n) => n + TABLE_PAGE)}>
                            Show more ({shown.length - tableLimit} remaining)
                          </Button>
                        </div>
                      )}
                    </>
                  )}
                </div>
                <div className="min-w-0">
                  {selected ? (
                    <DetailsPanel
                      node={selected}
                      data={data}
                      byId={byId}
                      onSelect={select}
                      busy={busy}
                      onPatch={(id, body) => patch.mutate({ id, body })}
                      onSetParent={(id, parentTenantId) => setParent.mutate({ id, parentTenantId })}
                      onClearParent={(id) => clearParent.mutate(id)}
                    />
                  ) : (
                    <Card><CardContent className="py-6 text-sm text-muted-foreground">Select a tenant to see its details.</CardContent></Card>
                  )}
                </div>
              </div>
            </>
          )}
        </PageContainer>
      </div>
    </RoleGuard>
  );
}
