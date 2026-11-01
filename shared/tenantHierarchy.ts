/**
 * The tenant hierarchy as data — pure functions over the parent links, shared
 * by the server (authorization, the overview API) and the client (the overview
 * graph). No imports, no I/O: what decides who may act where must be testable
 * without a database and must be ONE implementation, not a server copy and a
 * client copy that drift.
 *
 * The model. Each child tenant has at most one link to its parent
 * (tenant_parent_links, shared/schema.ts). A tenant with no link is top-level.
 * Links chain to any depth: grandparent → parents → tenants.
 *
 * The access rule. A user whose HOME tenant is a strict ancestor of tenant T may
 * act inside T. What they may do there is decided by every link on the path
 * from their home down to T — the links of T, of T's parent, and so on up to
 * (not including) the home tenant itself:
 *
 *   every link on the path is 'manage'  → the user keeps their own role
 *   any link on the path is 'triage'    → at most analyst (view and triage)
 *
 * The most restrictive link wins. Access flows DOWN only: nothing here ever
 * answers "yes" for the home tenant's parent, a sibling, or an unrelated tenant,
 * and `parentVisibleToChild` is not consulted — it is for phase 2's read-only
 * inherited content and never grants access to the parent's data.
 */

export type ParentAccess = "manage" | "triage";

/** One child's link to its parent, as the hierarchy code reads it. */
export interface HierarchyLink {
  tenantId: string;
  parentTenantId: string;
  policyPropagationEnabled: boolean;
  detectionAggregationEnabled: boolean;
  parentAccess: ParentAccess;
  parentVisibleToChild: boolean;
}

export interface HierarchyIndex {
  /** child → its link */
  links: ReadonlyMap<string, HierarchyLink>;
  /** parent → its children, sorted for a stable order */
  children: ReadonlyMap<string, readonly string[]>;
}

/** Anything other than an explicit 'manage' reads as the restrictive value. */
export function normalizeParentAccess(v: unknown): ParentAccess {
  return v === "manage" ? "manage" : "triage";
}

export function buildHierarchyIndex(links: Iterable<HierarchyLink>): HierarchyIndex {
  const byChild = new Map<string, HierarchyLink>();
  const kids = new Map<string, string[]>();
  for (const l of links) {
    const link: HierarchyLink = { ...l, parentAccess: normalizeParentAccess(l.parentAccess) };
    byChild.set(link.tenantId, link);
    const list = kids.get(link.parentTenantId);
    if (list) list.push(link.tenantId); else kids.set(link.parentTenantId, [link.tenantId]);
  }
  for (const list of kids.values()) list.sort();
  return { links: byChild, children: kids };
}

export interface ResolvedAccess {
  access: ParentAccess;
  /** Tenant ids from the home tenant down to the target, both included. */
  path: string[];
}

/**
 * What a user whose home tenant is `home` may do inside `target`, or null when
 * `target` is not STRICTLY below `home`. Walks up from the target; a loop in
 * the data (the database refuses one, but this does not assume it) answers
 * null — access is never granted through a cycle.
 */
export function resolveHierarchyAccess(index: HierarchyIndex, home: string | null | undefined, target: string | null | undefined): ResolvedAccess | null {
  if (!home || !target || home === target) return null;
  let access: ParentAccess = "manage";
  const up: string[] = [target];
  const seen = new Set<string>([target]);
  let cur = target;
  for (;;) {
    const link = index.links.get(cur);
    if (!link) return null;                       // reached a top-level tenant without passing home
    if (link.parentAccess !== "manage") access = "triage";
    const parent = link.parentTenantId;
    if (parent === home) { up.push(home); return { access, path: up.reverse() }; }
    if (seen.has(parent)) return null;            // a loop: never grant through one
    seen.add(parent);
    up.push(parent);
    cur = parent;
  }
}

/** The chain above a tenant, nearest first. Stops (without the repeat) on a loop. */
export function ancestorsOf(index: HierarchyIndex, tenantId: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>([tenantId]);
  let cur = tenantId;
  for (;;) {
    const link = index.links.get(cur);
    if (!link || seen.has(link.parentTenantId)) return out;
    out.push(link.parentTenantId);
    seen.add(link.parentTenantId);
    cur = link.parentTenantId;
  }
}

export interface Descendant {
  tenantId: string;
  /** 1 for a direct child of the root. */
  depth: number;
  /** Tenant ids from the root down to this tenant, both included. */
  path: string[];
  /** The most restrictive link between the root and this tenant. */
  access: ParentAccess;
}

/**
 * Every tenant strictly below `root`, breadth-first. Each tenant is reported
 * once even if the data were to contain a loop.
 */
export function descendantsOf(index: HierarchyIndex, root: string): Descendant[] {
  const out: Descendant[] = [];
  const seen = new Set<string>([root]);
  let frontier: Descendant[] = [{ tenantId: root, depth: 0, path: [root], access: "manage" }];
  while (frontier.length) {
    const next: Descendant[] = [];
    for (const node of frontier) {
      for (const child of index.children.get(node.tenantId) ?? []) {
        if (seen.has(child)) continue;
        seen.add(child);
        const link = index.links.get(child);
        const d: Descendant = {
          tenantId: child,
          depth: node.depth + 1,
          path: [...node.path, child],
          access: node.access === "triage" || link?.parentAccess !== "manage" ? "triage" : "manage",
        };
        out.push(d);
        next.push(d);
      }
    }
    frontier = next;
  }
  return out;
}

// ── Policy propagation (phase 2) ──────────────────────────────────────────────
//
// Content a tenant marks as applying to its children (a detection rule with
// appliesToChildren) reaches every tenant below it whose link path has
// policyPropagationEnabled on EVERY link on the way down. A link with it off
// cuts the whole subtree below that link, whatever the links further down say.
// Whether the child may SEE what it inherits is a second question: every link
// on the same path must also have parentVisibleToChild on — the most
// restrictive link wins, as it does for access.

/**
 * Every tenant that content owned by `owner` propagates to. Breadth-first;
 * stops descending at a link with propagation off; each tenant once.
 */
export function propagationTargets(index: HierarchyIndex, owner: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>([owner]);
  let frontier = [owner];
  while (frontier.length) {
    const next: string[] = [];
    for (const parent of frontier) {
      for (const child of index.children.get(parent) ?? []) {
        if (seen.has(child)) continue;
        seen.add(child);
        const link = index.links.get(child);
        if (!link || !link.policyPropagationEnabled) continue;   // cut: nothing below this link
        out.push(child);
        next.push(child);
      }
    }
    frontier = next;
  }
  return out;
}

export interface PropagationSource {
  tenantId: string;
  /** 1 for the direct parent. */
  depth: number;
  /** Every link from this source down to the tenant has parentVisibleToChild on. */
  visible: boolean;
}

/**
 * The tenants above `tenantId` whose propagated content reaches it, nearest
 * first. The walk up stops at the first link with propagation off: nothing
 * above that link reaches this tenant. Stops (without the repeat) on a loop.
 */
export function propagationSources(index: HierarchyIndex, tenantId: string): PropagationSource[] {
  const out: PropagationSource[] = [];
  const seen = new Set<string>([tenantId]);
  let cur = tenantId;
  let visible = true;
  for (let depth = 1; ; depth++) {
    const link = index.links.get(cur);
    if (!link || !link.policyPropagationEnabled || seen.has(link.parentTenantId)) return out;
    visible = visible && link.parentVisibleToChild;
    out.push({ tenantId: link.parentTenantId, depth, visible });
    seen.add(link.parentTenantId);
    cur = link.parentTenantId;
  }
}

// ── Detection aggregation (phase 3) ───────────────────────────────────────────
//
// A parent tenant's users may READ, from their home tenant and without
// switching, their own rows plus the rows of every tenant below them whose link
// path has detectionAggregationEnabled on EVERY link on the way down. A link
// with it off cuts the whole subtree below that link, whatever the links
// further down say — a reseller that does not aggregate to the MSSP keeps its
// own customers out of the MSSP's queue too. What the parent may DO to a row
// it sees is still the access rule above (manage / triage, the most
// restrictive link wins), decided per row against the row's own tenant.

export interface AggregationTarget {
  tenantId: string;
  /** 1 for a direct child of the parent. */
  depth: number;
  /** The most restrictive link between the parent and this tenant. */
  access: ParentAccess;
}

/**
 * Every tenant whose detections aggregate up to `parent`: breadth-first, each
 * tenant once, stopping at a link with aggregation off. Never includes the
 * parent itself, anything above it or beside it.
 */
export function aggregationScope(index: HierarchyIndex, parent: string): AggregationTarget[] {
  const out: AggregationTarget[] = [];
  const seen = new Set<string>([parent]);
  let frontier: AggregationTarget[] = [{ tenantId: parent, depth: 0, access: "manage" }];
  while (frontier.length) {
    const next: AggregationTarget[] = [];
    for (const node of frontier) {
      for (const child of index.children.get(node.tenantId) ?? []) {
        if (seen.has(child)) continue;
        seen.add(child);
        const link = index.links.get(child);
        if (!link || !link.detectionAggregationEnabled) continue;   // cut: nothing below this link
        const t: AggregationTarget = {
          tenantId: child,
          depth: node.depth + 1,
          access: node.access === "triage" || link.parentAccess !== "manage" ? "triage" : "manage",
        };
        out.push(t);
        next.push(t);
      }
    }
    frontier = next;
  }
  return out;
}

/** The effective role of `role` inside a tenant reached with `access`. Only ever lowers. */
export function roleUnderHierarchyAccess(role: string, access: ParentAccess): string {
  if (access === "manage") return role;
  return role === "admin" || role === "content_developer" ? "analyst" : role;
}

/** One tenant as the overview reports it. */
export interface HierarchyNodeView {
  id: string;
  name: string;
  /** null for a root of the caller's view — including the caller's own home, whose parent is never disclosed. */
  parentTenantId: string | null;
  depth: number;
  /** Names from the root of the view down to this tenant. */
  path: string[];
  childCount: number;
  descendantCount: number;
  /** The link to the parent, when the caller may see it; null for a root of the view. */
  link: Omit<HierarchyLink, "tenantId" | "parentTenantId"> & { updatedAt: string | null; updatedBy: string | null } | null;
  /** How the caller reaches this tenant. */
  access: "superadmin" | "home" | ParentAccess;
  canEditLink: boolean;
  /**
   * Detection aggregation (phase 3): whether this tenant's own link sends its
   * detections to its parent, and how many open offenses it holds — the
   * number its parent sees from it in the aggregated view. Absent on a
   * partial view.
   */
  aggregation?: {
    /** The link's own switch; null for a root of the view (its link is not shown). */
    toParent: boolean | null;
    /** Open + investigating offenses in this tenant. */
    openOffenses: number;
  };
  /** Policy propagation, as it stands for this tenant (phase 2 / 2b). Absent on a partial view. */
  propagation?: {
    /** Rules this tenant marks as applying to its children (enabled). */
    rulesPropagated: number;
    /** Enabled rules from above that reach this tenant through propagation-enabled links. */
    rulesInherited: number;
    /** Of those, the ones this tenant has opted out of (where the owner allows it). */
    rulesOptedOut: number;
    /**
     * The same three numbers per content type that propagates (phase 2b):
     * detection rules again under `rules`, then alert suppression rules,
     * saved searches, SOAR playbooks and custom parsers. Agent policies are
     * not a tenant-level object (an agent's config is its group's template
     * under its own overrides), so they have no entry.
     */
    types: Record<PropagatedContentKind, PropagationTypeCounts>;
  };
}

/** The content kinds the hierarchy propagates, in the order the overview lists them. */
export const PROPAGATED_CONTENT_KINDS = ["rules", "suppressions", "savedSearches", "playbooks", "parsers"] as const;
export type PropagatedContentKind = (typeof PROPAGATED_CONTENT_KINDS)[number];

export interface PropagationTypeCounts {
  /** Enabled items this tenant marks as applying to its children. */
  propagated: number;
  /** Enabled items from above that reach this tenant through propagation-enabled links. */
  inherited: number;
  /** Of those, the ones this tenant has opted out of (where the owner allows it). */
  optedOut: number;
}

/** What each kind is called on a page. */
export const PROPAGATED_CONTENT_LABEL: Record<PropagatedContentKind, { singular: string; plural: string }> = {
  rules: { singular: "detection rule", plural: "detection rules" },
  suppressions: { singular: "suppression rule", plural: "suppression rules" },
  savedSearches: { singular: "saved search", plural: "saved searches" },
  playbooks: { singular: "SOAR playbook", plural: "SOAR playbooks" },
  parsers: { singular: "custom parser", plural: "custom parsers" },
};

export interface HierarchyCounts {
  /** Every tenant in the view. */
  entities: number;
  /** Tenants with at least one child. */
  parents: number;
  /** Tenants with no children. */
  tenants: number;
  /** Links (child → parent) visible in the view. */
  links: number;
  propagationEnabled: number;
  propagationDisabled: number;
  aggregationEnabled: number;
  aggregationDisabled: number;
  triageLinks: number;
}

export function hierarchyCounts(nodes: readonly Pick<HierarchyNodeView, "childCount" | "link">[]): HierarchyCounts {
  const c: HierarchyCounts = {
    entities: nodes.length, parents: 0, tenants: 0, links: 0,
    propagationEnabled: 0, propagationDisabled: 0, aggregationEnabled: 0, aggregationDisabled: 0, triageLinks: 0,
  };
  for (const n of nodes) {
    if (n.childCount > 0) c.parents++; else c.tenants++;
    if (!n.link) continue;
    c.links++;
    if (n.link.policyPropagationEnabled) c.propagationEnabled++; else c.propagationDisabled++;
    if (n.link.detectionAggregationEnabled) c.aggregationEnabled++; else c.aggregationDisabled++;
    if (n.link.parentAccess !== "manage") c.triageLinks++;
  }
  return c;
}
