/**
 * The tenant overview's views — legend, graph and table — as plain components
 * over the data GET /api/tenant-hierarchy returns. No fetching here, so the
 * page owns the requests and a gate can render these with react-dom/server.
 *
 * The graph is SVG drawn by hand with a layered left-to-right layout: the top
 * of the estate on the left, leaf tenants on the right, each parent centred on
 * its children. @xyflow/react is already a dependency, but it brings no layout
 * and measures every node on mount (AttackPathGraph caps itself at 150 nodes
 * for that reason); an estate of hundreds of tenants needs collapse and search
 * more than it needs a canvas library, and both are cheap over a tree.
 *
 * Edges carry the link's two switches: colour is detection aggregation
 * (enabled / disabled), dash is policy propagation (solid enabled, dashed
 * disabled), and an amber T marks a link whose parent access is triage.
 */
import { useMemo } from "react";
import type { HierarchyCounts, HierarchyNodeView } from "@shared/tenantHierarchy";
import { cn } from "@/lib/utils";

export type { HierarchyCounts, HierarchyNodeView };

export interface TenantHierarchyData {
  caller: { isSuperAdmin: boolean; homeTenantId: string | null; canSetParents: boolean };
  roots: string[];
  nodes: HierarchyNodeView[];
  counts: HierarchyCounts;
}

// ── Visibility: collapse + search ─────────────────────────────────────────────

/**
 * Which tenants the views show. With a search, every match and the chain above
 * it (so a match is never shown floating without its parents), whatever is
 * collapsed. Without one, everything not hidden under a collapsed ancestor.
 * Input and output are in tree order.
 */
export function visibleTenantNodes(nodes: readonly HierarchyNodeView[], collapsed: ReadonlySet<string>, query: string): {
  nodes: HierarchyNodeView[];
  matches: Set<string>;
} {
  const q = query.trim().toLowerCase();
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const matches = new Set<string>();
  if (q) {
    const keep = new Set<string>();
    for (const n of nodes) {
      if (n.name.toLowerCase().includes(q) || n.id.toLowerCase().includes(q)) {
        matches.add(n.id);
        let cur: HierarchyNodeView | undefined = n;
        while (cur && !keep.has(cur.id)) {
          keep.add(cur.id);
          cur = cur.parentTenantId ? byId.get(cur.parentTenantId) : undefined;
        }
      }
    }
    return { nodes: nodes.filter((n) => keep.has(n.id)), matches };
  }
  const out: HierarchyNodeView[] = [];
  let hideBelowDepth = Infinity;
  for (const n of nodes) {
    if (n.depth > hideBelowDepth) continue;
    hideBelowDepth = Infinity;
    out.push(n);
    if (collapsed.has(n.id) && n.childCount > 0) hideBelowDepth = n.depth;
  }
  return { nodes: out, matches };
}

/**
 * The collapse state an estate opens in: everything open while it is small;
 * past `threshold` tenants, every parent below the top level starts folded, so
 * the first paint is the top of the estate and its parents rather than a wall
 * of hundreds of leaves.
 */
export function initialCollapsed(nodes: readonly HierarchyNodeView[], threshold = 150): Set<string> {
  if (nodes.length <= threshold) return new Set();
  return new Set(nodes.filter((n) => n.depth >= 1 && n.childCount > 0).map((n) => n.id));
}

// ── Layout ───────────────────────────────────────────────────────────────────

export const GRAPH = {
  colWidth: 250,
  rowHeight: 46,
  parentW: 196, parentH: 40,
  leafW: 176, leafH: 30,
  pad: 24,
} as const;

export interface GraphLayout {
  pos: Map<string, { x: number; y: number }>;
  edges: Array<{ from: string; to: string; node: HierarchyNodeView }>;
  width: number;
  height: number;
}

/**
 * Layered left-to-right layout over the VISIBLE nodes (tree order): column by
 * depth, one row per visible leaf, each parent centred between its first and
 * last visible child. Linear in the number of nodes.
 */
export function layoutTenantGraph(nodes: readonly HierarchyNodeView[]): GraphLayout {
  const visible = new Set(nodes.map((n) => n.id));
  const kids = new Map<string, string[]>();
  const roots: string[] = [];
  for (const n of nodes) {
    if (n.parentTenantId && visible.has(n.parentTenantId)) {
      const k = kids.get(n.parentTenantId);
      if (k) k.push(n.id); else kids.set(n.parentTenantId, [n.id]);
    } else roots.push(n.id);
  }
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const pos = new Map<string, { x: number; y: number }>();
  let row = 0;
  let maxDepth = 0;
  // Iterative post-order, so a deep chain cannot overflow the stack.
  for (const root of roots) {
    const stack: Array<{ id: string; depth: number; i: number }> = [{ id: root, depth: 0, i: 0 }];
    while (stack.length) {
      const top = stack[stack.length - 1];
      const children = kids.get(top.id) ?? [];
      if (top.i < children.length) {
        stack.push({ id: children[top.i++], depth: top.depth + 1, i: 0 });
        continue;
      }
      stack.pop();
      maxDepth = Math.max(maxDepth, top.depth);
      const x = GRAPH.pad + top.depth * GRAPH.colWidth;
      if (children.length === 0) {
        pos.set(top.id, { x, y: GRAPH.pad + row * GRAPH.rowHeight + GRAPH.rowHeight / 2 });
        row++;
      } else {
        const first = pos.get(children[0])!.y;
        const last = pos.get(children[children.length - 1])!.y;
        pos.set(top.id, { x, y: (first + last) / 2 });
      }
    }
  }
  const edges: GraphLayout["edges"] = [];
  for (const n of nodes) {
    if (n.parentTenantId && visible.has(n.parentTenantId) && byId.get(n.id)) edges.push({ from: n.parentTenantId, to: n.id, node: n });
  }
  return {
    pos,
    edges,
    width: GRAPH.pad * 2 + maxDepth * GRAPH.colWidth + GRAPH.parentW + 40,
    height: GRAPH.pad * 2 + Math.max(1, row) * GRAPH.rowHeight,
  };
}

// ── Legend ────────────────────────────────────────────────────────────────────

const EDGE_AGG_ON = "#06b6d4";   // cyan-500
const EDGE_AGG_OFF = "#94a3b8";  // slate-400
const TRIAGE = "#f59e0b";        // amber-500

function LineSample({ color, dashed }: { color: string; dashed?: boolean }) {
  return (
    <svg width="28" height="10" aria-hidden="true" className="shrink-0">
      <line x1="1" y1="5" x2="27" y2="5" stroke={color} strokeWidth="2.5" strokeDasharray={dashed ? "5 4" : undefined} />
    </svg>
  );
}

function LegendItem({ testId, label, value, sample }: { testId: string; label: string; value: number; sample?: React.ReactNode }) {
  return (
    <div className="flex items-center gap-2 rounded-md border border-border bg-card px-3 py-2" data-testid={testId}>
      {sample}
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className="ml-auto text-sm font-semibold tabular-nums text-foreground" data-testid={`${testId}-count`}>{value}</span>
    </div>
  );
}

export function HierarchyLegend({ counts }: { counts: HierarchyCounts }) {
  return (
    <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 xl:grid-cols-8" data-testid="hierarchy-legend">
      <LegendItem testId="legend-entities" label="All entities" value={counts.entities} />
      <LegendItem testId="legend-parents" label="Parent tenants" value={counts.parents}
        sample={<span className="h-3 w-4 shrink-0 rounded-sm border-2 border-sky-500 bg-sky-500/15" aria-hidden="true" />} />
      <LegendItem testId="legend-tenants" label="Tenants" value={counts.tenants}
        sample={<span className="h-3 w-4 shrink-0 rounded-full border border-slate-400 bg-card" aria-hidden="true" />} />
      <LegendItem testId="legend-propagation-on" label="Propagation enabled" value={counts.propagationEnabled} sample={<LineSample color={EDGE_AGG_OFF} />} />
      <LegendItem testId="legend-propagation-off" label="Propagation disabled" value={counts.propagationDisabled} sample={<LineSample color={EDGE_AGG_OFF} dashed />} />
      <LegendItem testId="legend-aggregation-on" label="Aggregation enabled" value={counts.aggregationEnabled} sample={<LineSample color={EDGE_AGG_ON} />} />
      <LegendItem testId="legend-aggregation-off" label="Aggregation disabled" value={counts.aggregationDisabled} sample={<LineSample color={EDGE_AGG_OFF} />} />
      <LegendItem testId="legend-triage" label="Triage-only links" value={counts.triageLinks}
        sample={<span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-[9px] font-bold text-white" style={{ background: TRIAGE }} aria-hidden="true">T</span>} />
    </div>
  );
}

// ── Graph ─────────────────────────────────────────────────────────────────────

function clip(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

export function TenantHierarchyGraph({
  nodes, allNodes, selectedId, matches, collapsed, onSelect, onToggle, zoom = 1,
}: {
  /** The visible nodes, in tree order. */
  nodes: readonly HierarchyNodeView[];
  /** Every node, for "+N hidden" counts on folded parents. */
  allNodes: readonly HierarchyNodeView[];
  selectedId: string | null;
  matches: ReadonlySet<string>;
  collapsed: ReadonlySet<string>;
  onSelect: (id: string) => void;
  onToggle: (id: string) => void;
  zoom?: number;
}) {
  const layout = useMemo(() => layoutTenantGraph(nodes), [nodes]);
  const descendantCount = useMemo(() => new Map(allNodes.map((n) => [n.id, n.descendantCount])), [allNodes]);
  const width = Math.max(layout.width, 320);
  const height = Math.max(layout.height, 120);
  return (
    <svg
      width={width * zoom}
      height={height * zoom}
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label={`Tenant hierarchy graph, ${nodes.length} tenants shown`}
      data-testid="hierarchy-graph"
      className="select-none"
    >
      <g>
        {layout.edges.map(({ from, to, node }) => {
          const a = layout.pos.get(from); const b = layout.pos.get(to);
          if (!a || !b || !node.link) return null;
          const fromW = GRAPH.parentW;
          const x1 = a.x + fromW; const y1 = a.y;
          const x2 = b.x; const y2 = b.y;
          const mx = (x1 + x2) / 2;
          const color = node.link.detectionAggregationEnabled ? EDGE_AGG_ON : EDGE_AGG_OFF;
          return (
            <g key={`${from}->${to}`} data-testid={`edge-${to}`}
              data-propagation={node.link.policyPropagationEnabled ? "on" : "off"}
              data-aggregation={node.link.detectionAggregationEnabled ? "on" : "off"}
              data-access={node.link.parentAccess}>
              <path d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`} fill="none" stroke={color}
                strokeWidth={2} strokeDasharray={node.link.policyPropagationEnabled ? undefined : "6 5"} />
              {node.link.parentAccess !== "manage" && (
                <g transform={`translate(${x2 - 14} ${y2})`}>
                  <circle r={7} fill={TRIAGE} />
                  <text textAnchor="middle" dy="3" fontSize="9" fontWeight="700" fill="#fff">T</text>
                </g>
              )}
            </g>
          );
        })}
      </g>
      <g>
        {nodes.map((n) => {
          const p = layout.pos.get(n.id);
          if (!p) return null;
          const isParent = n.childCount > 0;
          const w = isParent ? GRAPH.parentW : GRAPH.leafW;
          const h = isParent ? GRAPH.parentH : GRAPH.leafH;
          const selected = n.id === selectedId;
          const folded = isParent && collapsed.has(n.id) && matches.size === 0;
          const hidden = folded ? descendantCount.get(n.id) ?? 0 : 0;
          return (
            <g
              key={n.id}
              transform={`translate(${p.x} ${p.y - h / 2})`}
              role="button"
              tabIndex={0}
              aria-label={`${n.name}${isParent ? `, parent of ${n.childCount}` : ""}`}
              aria-pressed={selected}
              data-testid={`graph-node-${n.id}`}
              data-kind={isParent ? "parent" : "tenant"}
              className="cursor-pointer outline-none"
              onClick={() => onSelect(n.id)}
              onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect(n.id); } }}
            >
              <title>{n.path.join(" › ")}</title>
              <rect
                width={w} height={h} rx={isParent ? 9 : h / 2}
                className={cn(
                  isParent ? "fill-sky-500/15 stroke-sky-500" : "fill-card stroke-slate-400 dark:stroke-slate-500",
                  matches.has(n.id) && "stroke-yellow-400",
                  selected && "stroke-amber-500",
                )}
                strokeWidth={selected ? 3 : n.depth === 0 ? 2.5 : isParent ? 2 : 1.25}
              />
              <text x={isParent ? 12 : 14} y={isParent ? 17 : h / 2 + 4} fontSize={isParent ? 12.5 : 12} fontWeight={isParent ? 600 : 500} className="fill-foreground">
                {clip(n.name, isParent ? 22 : 21)}
              </text>
              {isParent && (
                <text x={12} y={32} fontSize={10} className="fill-muted-foreground">
                  {n.depth === 0 && n.access === "home" ? "Your tenant · " : ""}{n.childCount} child{n.childCount === 1 ? "" : "ren"} · {n.descendantCount} below
                </text>
              )}
              {isParent && (
                <g
                  transform={`translate(${w} ${h / 2})`}
                  role="button"
                  aria-label={folded ? `Expand ${n.name}` : `Collapse ${n.name}`}
                  data-testid={`graph-toggle-${n.id}`}
                  onClick={(e) => { e.stopPropagation(); onToggle(n.id); }}
                >
                  <circle r={9} className="fill-background stroke-sky-500" strokeWidth={1.5} />
                  <text textAnchor="middle" dy="4" fontSize="12" fontWeight="700" className="fill-sky-500">{folded ? "+" : "−"}</text>
                  {folded && hidden > 0 && (
                    <text x={14} dy="4" fontSize="10" className="fill-muted-foreground">{hidden}</text>
                  )}
                </g>
              )}
            </g>
          );
        })}
      </g>
    </svg>
  );
}

// ── Table ─────────────────────────────────────────────────────────────────────

function OnOff({ on, testId }: { on: boolean | undefined; testId?: string }) {
  if (on === undefined) return <span className="text-muted-foreground">—</span>;
  return (
    <span data-testid={testId} className={cn("inline-flex items-center rounded px-1.5 py-0.5 text-[11px] font-medium",
      on ? "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300" : "bg-slate-500/15 text-slate-600 dark:text-slate-300")}>
      {on ? "Enabled" : "Disabled"}
    </span>
  );
}

export const ACCESS_LABEL: Record<HierarchyNodeView["access"], string> = {
  superadmin: "Superadmin",
  home: "Your tenant",
  manage: "Manage",
  triage: "Triage (analyst)",
};

export function TenantHierarchyTable({
  nodes, byId, selectedId, onSelect, limit,
}: {
  nodes: readonly HierarchyNodeView[];
  byId: ReadonlyMap<string, HierarchyNodeView>;
  selectedId: string | null;
  onSelect: (id: string) => void;
  limit?: number;
}) {
  const shown = limit ? nodes.slice(0, limit) : nodes;
  return (
    <div className="overflow-x-auto rounded-md border border-border">
      <table className="w-full text-sm" data-testid="hierarchy-table">
        <thead className="bg-muted/50 text-xs uppercase tracking-wide text-muted-foreground">
          <tr>
            <th className="px-3 py-2 text-left font-medium">Tenant</th>
            <th className="px-3 py-2 text-left font-medium">Type</th>
            <th className="px-3 py-2 text-left font-medium">Parent</th>
            <th className="px-3 py-2 text-right font-medium">Children</th>
            <th className="px-3 py-2 text-left font-medium">Policy propagation</th>
            <th className="px-3 py-2 text-left font-medium">Detection aggregation</th>
            <th className="px-3 py-2 text-left font-medium">Parent access</th>
            <th className="px-3 py-2 text-left font-medium">Parent visible to child</th>
            <th className="px-3 py-2 text-left font-medium">Your access</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((n) => (
            <tr
              key={n.id}
              data-testid={`hierarchy-row-${n.id}`}
              onClick={() => onSelect(n.id)}
              className={cn("cursor-pointer border-t border-border hover:bg-muted/40", n.id === selectedId && "bg-amber-500/10")}
            >
              <td className="px-3 py-1.5">
                <span style={{ paddingLeft: `${n.depth * 16}px` }} className="inline-flex items-center gap-1.5">
                  <span className={cn("inline-block h-2.5 w-2.5 shrink-0", n.childCount > 0 ? "rounded-sm border-2 border-sky-500" : "rounded-full border border-slate-400")} aria-hidden="true" />
                  <span className="font-medium text-foreground">{n.name}</span>
                </span>
              </td>
              <td className="px-3 py-1.5 text-muted-foreground">{n.childCount > 0 ? "Parent tenant" : "Tenant"}</td>
              <td className="px-3 py-1.5 text-muted-foreground" data-testid={`hierarchy-row-${n.id}-parent`}>
                {n.parentTenantId ? (byId.get(n.parentTenantId)?.name ?? n.parentTenantId) : "—"}
              </td>
              <td className="px-3 py-1.5 text-right tabular-nums">{n.childCount}</td>
              <td className="px-3 py-1.5"><OnOff on={n.link?.policyPropagationEnabled} testId={`hierarchy-row-${n.id}-propagation`} /></td>
              <td className="px-3 py-1.5"><OnOff on={n.link?.detectionAggregationEnabled} testId={`hierarchy-row-${n.id}-aggregation`} /></td>
              <td className="px-3 py-1.5" data-testid={`hierarchy-row-${n.id}-parent-access`}>
                {n.link ? (n.link.parentAccess === "manage" ? "Manage" : "Triage") : <span className="text-muted-foreground">—</span>}
              </td>
              <td className="px-3 py-1.5">{n.link ? (n.link.parentVisibleToChild ? "Yes" : "No") : <span className="text-muted-foreground">—</span>}</td>
              <td className="px-3 py-1.5 text-muted-foreground">{ACCESS_LABEL[n.access]}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
